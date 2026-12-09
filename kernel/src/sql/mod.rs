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
            sel.where_.as_ref().map(|w| w.columns(&mut cols));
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
        Err(e) => to_ret(json!({"ok": false, "error": e, "normalized": lexer::normalize(&i.sql)}).to_string()),
    }
}

/// `xk_sql_rewrite(json)` → structurally rewritten payload.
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
            Some((dbms, version)) => to_ret(json!({"found": true, "dbms": dbms, "version": version}).to_string()),
            None => to_ret(json!({"found": false}).to_string()),
        },
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_sql_union_align(json)` → column list / order-by ladder.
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
                i.marker_col.map(|c| (c, i.marker.as_deref().unwrap_or("xql"))),
            );
            to_ret(json!({"order_by_ladder": ladder, "union_nulls": nulls}).to_string())
        }
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_sql_metadata(json)` → dialect-correct enumeration query.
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
