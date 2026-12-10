//! SQL front end: lexer → parser → structural rewriter → payload grammar.
//!
//! Replaces the fragile `payload.replace(...)` model with token-aware edits, and
//! gives the engine a real statement model (arity, tables, columns, WHERE tree)
//! so UNION alignment and enumeration queries are built instead of guessed.

pub mod lexer;
pub mod parser;
pub mod payloads;
pub mod rewriter;

use crate::ffi::to_ret;
use serde::Deserialize;
use serde_json::json;
use std::os::raw::c_char;

unsafe fn cstr_input(input: *const c_char) -> Option<String> {
    crate::tamper::cstr(input)
}

/// `xk_sql_lex(json)` → tokens with kinds and byte spans.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_sql_lex(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        sql: String,
        #[serde(default)]
        include_ws: bool,
    }
    match serde_json::from_str::<In>(&s) {
        Ok(i) => {
            let toks: Vec<_> = lexer::lex(&i.sql)
                .into_iter()
                .filter(|t| i.include_ws || (t.kind != lexer::Kind::Whitespace && t.kind != lexer::Kind::Eof))
                .map(|t| json!({"kind": format!("{:?}", t.kind).to_lowercase(), "text": t.text, "start": t.start, "end": t.end}))
                .collect();
            to_ret(json!({"tokens": toks, "normalized": lexer::normalize(&i.sql)}).to_string())
        }
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_sql_parse(json)` → statement tree, arity, tables, columns.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_sql_parse(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        sql: String,
    }
    let i: In = match serde_json::from_str(&s) {
        Ok(v) => v,
        Err(e) => return to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    };
    match parser::parse(&i.sql) {
        Ok(parser::Statement::Select(sel)) => {
            let mut cols = Vec::new();
            if let Some(w) = sel.where_.as_ref() {
                w.columns(&mut cols);
            }
            to_ret(
                json!({
                    "ok": true,
                    "statement": "select",
                    "arity": sel.arity(),
                    "distinct": sel.distinct,
                    "tables": sel.tables(),
                    "where_columns": cols,
                    "has_where": sel.where_.is_some(),
                    "where_depth": sel.where_.as_ref().map(|w| w.depth()).unwrap_or(0),
                    "order_by": sel.order_by.len(),
                    "limit": sel.limit,
                    "union": sel.union.is_some(),
                    "union_all": sel.union_all,
                    "normalized": lexer::normalize(&i.sql),
                    "tree": sel,
                })
                .to_string(),
            )
        }
        Ok(parser::Statement::Other { head, sql }) => to_ret(
            json!({
                "ok": true, "statement": head.to_lowercase(), "raw": sql,
                "normalized": lexer::normalize(&i.sql),
            })
            .to_string(),
        ),
        Err(e) => to_ret(
            json!({"ok": false, "error": e, "normalized": lexer::normalize(&i.sql)}).to_string(),
        ),
    }
}

/// `xk_sql_rewrite(json)` → structurally rewritten payload.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_sql_rewrite(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        sql: String,
        #[serde(default)]
        opts: rewriter::RewriteOpts,
    }
    match serde_json::from_str::<In>(&s) {
        Ok(i) => {
            let r = rewriter::rewrite(&i.sql, &i.opts);
            to_ret(json!(r).to_string())
        }
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_sql_payloads(json)` → generated payload set for a DBMS + risk level.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_sql_payloads(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        #[serde(default = "mysql")]
        dbms: String,
        #[serde(default = "one")]
        risk: u8,
        #[serde(default = "five")]
        delay_secs: u32,
    }
    fn mysql() -> String {
        "mysql".into()
    }
    fn one() -> u8 {
        1
    }
    fn five() -> u32 {
        5
    }
    match serde_json::from_str::<In>(&s) {
        Ok(i) => {
            let list = payloads::generate(&i.dbms, i.risk, i.delay_secs);
            to_ret(json!({"payloads": list, "count": list.len()}).to_string())
        }
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_sql_fingerprint(json)` → DBMS/version from free text.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_sql_fingerprint(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        text: String,
    }
    match serde_json::from_str::<In>(&s) {
        Ok(i) => match payloads::fingerprint_dbms(&i.text) {
            Some((dbms, version)) => {
                to_ret(json!({"found": true, "dbms": dbms, "version": version}).to_string())
            }
            None => to_ret(json!({"found": false}).to_string()),
        },
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_os_plan(json)` — the command-execution plan for a dialect.
///
/// `authorized` must come from an explicit user acknowledgement; without it the
/// plan carries no SQL at all.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_os_plan(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        #[serde(default = "mysql")]
        dbms: String,
        #[serde(default)]
        authorized: bool,
        #[serde(default)]
        channel: Option<String>,
        #[serde(default)]
        path: Option<String>,
    }
    fn mysql() -> String {
        "mysql".into()
    }
    let i: In = match serde_json::from_str(&s) {
        Ok(v) => v,
        Err(e) => return to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    };
    let plan = match i.channel.as_deref() {
        Some("web") => crate::os::web_plan(
            &i.dbms,
            i.authorized,
            i.path.as_deref().unwrap_or("/var/www/html/x.jsp"),
        ),
        _ => crate::os::plan(&i.dbms, i.authorized),
    };
    to_ret(
        json!({
            "plan": plan,
            "render": plan.render(),
            "cleanup": plan.cleanup(),
        })
        .to_string(),
    )
}

/// `xk_os_capability(json)` — what a dialect can do, without building a plan.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_os_capability(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        dbms: String,
    }
    match serde_json::from_str::<In>(&s) {
        Ok(i) => {
            let (channel, why) = crate::os::capability(&i.dbms);
            to_ret(
                json!({
                    "dbms": crate::sql::payloads::normalize_dialect(&i.dbms),
                    "channel": channel,
                    "supported": why.is_none(),
                    "reason": why,
                })
                .to_string(),
            )
        }
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_sql_shell_expr(json)` → the expression the shell should bisect.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_sql_shell_expr(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        query: String,
        #[serde(default = "mysql")]
        dbms: String,
    }
    fn mysql() -> String {
        "mysql".into()
    }
    match serde_json::from_str::<In>(&s) {
        Ok(i) => to_ret(
            json!({
                "expr": payloads::shell_expr(&i.dbms, &i.query),
                "dialect": payloads::normalize_dialect(&i.dbms),
            })
            .to_string(),
        ),
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_sql_dialects()` → supported dialects and their capabilities.
#[no_mangle]
pub extern "C" fn xk_sql_dialects() -> *mut c_char {
    let list: Vec<_> = payloads::SUPPORTED_DIALECTS
        .iter()
        .filter(|d| **d != "postgres") // alias, not a primary name
        .chain(payloads::PARTIAL_DIALECTS.iter())
        .map(|d| {
            json!({
                "name": d,
                "comment": payloads::line_comment(d),
                "has_delay": !payloads::generate(d, 1, 1).iter().all(|p| p.family != payloads::Family::Time),
                "version_query": !payloads::metadata_query("version", d, "", "").is_empty(),
                "databases_query": !payloads::metadata_query("databases", d, "", "").is_empty(),
                "tables_query": !payloads::metadata_query("tables", d, "x", "").is_empty(),
                "columns_query": !payloads::metadata_query("columns", d, "x", "t").is_empty(),
                "partial": payloads::PARTIAL_DIALECTS.contains(d),
            })
        })
        .collect();
    to_ret(json!({"dialects": list, "count": list.len()}).to_string())
}

/// `xk_sql_normalize_dialect(json)` → canonical dialect name + support flag.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_sql_normalize_dialect(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        dbms: String,
    }
    match serde_json::from_str::<In>(&s) {
        Ok(i) => to_ret(
            json!({
                "dialect": payloads::normalize_dialect(&i.dbms),
                "supported": payloads::dialect_supported(&i.dbms),
                "complete": payloads::dialect_complete(&i.dbms),
                "comment": payloads::line_comment(&i.dbms),
            })
            .to_string(),
        ),
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_sql_union_align(json)` → column list / order-by ladder.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_sql_union_align(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        #[serde(default = "ten")]
        max_columns: usize,
        #[serde(default)]
        marker_col: Option<usize>,
        #[serde(default)]
        marker: Option<String>,
    }
    fn ten() -> usize {
        10
    }
    match serde_json::from_str::<In>(&s) {
        Ok(i) => {
            let ladder = payloads::order_by_ladder(i.max_columns.min(64));
            let nulls = payloads::union_nulls(
                i.max_columns.min(64),
                i.marker_col
                    .map(|c| (c, i.marker.as_deref().unwrap_or("xql"))),
            );
            to_ret(json!({"order_by_ladder": ladder, "union_nulls": nulls}).to_string())
        }
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_sql_metadata(json)` → dialect-correct enumeration query.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_sql_metadata(input: *const c_char) -> *mut c_char {
    let s = match cstr_input(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        kind: String,
        #[serde(default = "mysql")]
        dbms: String,
        #[serde(default)]
        scope: String,
        #[serde(default)]
        table: String,
    }
    fn mysql() -> String {
        "mysql".into()
    }
    match serde_json::from_str::<In>(&s) {
        Ok(i) => {
            let q = payloads::metadata_query(&i.kind, &i.dbms, &i.scope, &i.table);
            to_ret(json!({"query": q, "empty": q.is_empty()}).to_string())
        }
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}
