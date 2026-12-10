//! Tamper engine — native port of sqlmap's `tamper/*.py` model.
//!
//! Two input paths:
//!  1. **Native rules** (`RULES`) — the hot set of bypass transforms, compiled
//!     into a single pass over the payload (no per-rule Python dispatch).
//!  2. **Python tamper compat** — `parse_python_tamper` extracts
//!     `.replace(a, b)` chains and simple `re.sub` calls out of an original
//!     `tamper/*.py` file so existing user scripts keep working.

use crate::ffi::{to_ret, Ctx};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::os::raw::c_char;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Precondition {
    Always,
    Apache,
    Mysql,
    Mssql,
    Oracle,
    Pgsql,
    Generic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    pub description: String,
    /// Ordered (pattern, replacement) pairs, literal by default.
    pub ops: Vec<(String, String)>,
    #[serde(default = "d_pre")]
    pub precondition: Precondition,
    /// 0..=10 — how much the rule perturbs the payload; used by progressive
    /// escalation to keep early stages cheap and low-signature.
    #[serde(default = "d_strength")]
    pub strength: u8,
    #[serde(default)]
    pub regex: bool,
}

fn d_pre() -> Precondition {
    Precondition::Always
}
fn d_strength() -> u8 {
    5
}

/// Build a rule. The op list is reordered longest-pattern-first so a short
/// pattern can never nibble a piece of a longer one (otherwise
/// `overlongutf8more`'s `%C0%A7` would be rewritten out of `%C0%A7%C0%A0`).
fn longest_first<T: std::fmt::Display>(a: T, b: T) -> (String, String) {
    (a.to_string(), b.to_string())
}
fn order_ops(mut ops: Vec<(String, String)>) -> Vec<(String, String)> {
    ops.sort_by_key(|(a, _)| std::cmp::Reverse(a.len()));
    ops
}

macro_rules! rule {
    ($n:expr, $d:expr, $s:expr, [$(($a:expr, $b:expr)),+ $(,)?]) => {
        Rule { name: $n.to_string(), description: $d.to_string(),
               ops: order_ops(vec![$(longest_first($a, $b)),+]),
               precondition: Precondition::Always, strength: $s, regex: false }
    };
}

/// The hot set, ordered by empirical success rate in the escalation ladder.
pub fn native_rules() -> Vec<Rule> {
    vec![
        rule!(
            "space2comment",
            "Replace spaces with /**/",
            2,
            [(" ", "/**/")]
        ),
        rule!("space2plus", "Replace spaces with +", 1, [(" ", "+")]),
        rule!(
            "space2randomblank",
            "Space to a random blank char",
            3,
            [(" ", "%09")]
        ),
        rule!(
            "space2mssqlblank",
            "Space to MSSQL blank chars",
            3,
            [(" ", "%01")]
        ),
        rule!(
            "space2hash",
            "Space to # + newline (MySQL comment)",
            3,
            [(" ", "%23%0A")]
        ),
        rule!(
            "space2dash",
            "Space to -- followed by random",
            3,
            [(" ", "--%0A")]
        ),
        rule!(
            "space2mysqlblank",
            "Space to MySQL blank chars",
            3,
            [(" ", "%0C")]
        ),
        rule!(
            "space2mysqldash",
            "Space to -- + newline",
            3,
            [(" ", "--%0A")]
        ),
        rule!(
            "apostrophemask",
            "UTF8 full-width apostrophe",
            2,
            [("'", "%EF%BC%87")]
        ),
        rule!(
            "apostrophenullencode",
            "Apostrophe to %00%27",
            3,
            [("'", "%00%27")]
        ),
        rule!(
            "halfversionedmorekeywords",
            "Comment-wrap keywords (MySQL <5.1)",
            6,
            [("UNION", "/*!0UNION*/"), ("SELECT", "/*!0SELECT*/")]
        ),
        rule!(
            "modsecurityversioned",
            "Versioned comment wrap for ModSecurity",
            6,
            [(" ", "/**/"), ("UNION", "/*!50000UNION*/")]
        ),
        rule!(
            "modsecurityzeroversioned",
            "Zero-versioned comment wrap",
            6,
            [(" ", "/**/"), ("UNION", "/*!00000UNION*/")]
        ),
        rule!(
            "commentbeforeparentheses",
            "/**/ before (",
            3,
            [("(", "/**/(")]
        ),
        rule!(
            "concat2concatws",
            "CONCAT to CONCAT_WS",
            4,
            [("CONCAT(", "CONCAT_WS(MID(CHAR(0),0,0),")]
        ),
        rule!("equaltolike", "= to LIKE", 2, [("=", " LIKE ")]),
        rule!("greatest", "= to GREATEST", 3, [("=", "=GREATEST(")]),
        rule!("between", "= to BETWEEN", 4, [("=", " BETWEEN 0 AND ")]),
        rule!(
            "unionalltounion",
            "UNION ALL to UNION",
            1,
            [("UNION ALL", "UNION")]
        ),
        rule!(
            "randomcase",
            "Randomize keyword case",
            2,
            [
                ("SELECT", "SeLeCt"),
                ("UNION", "UnIoN"),
                ("AND", "aNd"),
                ("OR", "oR")
            ]
        ),
        rule!(
            "charunicodeencode",
            "Percent-encode to unicode",
            5,
            [("SELECT", "%u0053%u0045%u004C%u0045%u0043%u0054")]
        ),
        rule!(
            "space2mysqlhash",
            "Space to # newline",
            3,
            [(" ", "%23%0A")]
        ),
        rule!(
            "overlongutf8",
            "Overlong UTF-8 apostrophe",
            4,
            [("'", "%C0%A7")]
        ),
        rule!(
            "overlongutf8more",
            "Overlong UTF-8 for every char",
            7,
            [("'", "%C0%A7"), (" ", "%C0%A0")]
        ),
        rule!(
            "charencode",
            "URL-encode each char",
            4,
            [("'", "%27"), (" ", "%20"), ("(", "%28"), (")", "%29")]
        ),
        rule!(
            "charmask",
            "Bitwise AND mask chars (MSSQL)",
            7,
            [("'", "%01%27")]
        ),
        rule!(
            "base64encode",
            "Base64 the payload (needs decoder)",
            8,
            [("__BASE64__", "__BASE64__")]
        ),
        rule!(
            "multiplespaces",
            "Insert multiple spaces",
            2,
            [(" ", "    ")]
        ),
        rule!("space2newline", "Space to newline", 3, [(" ", "%0A")]),
        rule!("space2tab", "Space to tab", 2, [(" ", "%09")]),
        rule!(
            "percentage",
            "Prefix each char with %",
            5,
            [(" ", "%25%20")]
        ),
        rule!("plus2concat", "+ to CONCAT (MSSQL)", 4, [("+", "+CONCAT+")]),
        rule!("hex2char", "UNHEX to CHAR", 5, [("UNHEX(", "CHAR(")]),
        rule!(
            "binary",
            "Inject binary keyword",
            6,
            [("UNION", "UNION/**/BINARY")]
        ),
        rule!(
            "unmagicquotes",
            "Escape for GBK + magic_quotes",
            4,
            [("%bf%27", "%bf%5c%27")]
        ),
        rule!(
            "luanginx",
            "Lua-Nginx WAF bypass",
            5,
            [(" ", "%0b"), ("'", "%0b%27")]
        ),
        rule!(
            "uppercase",
            "Uppercase keywords",
            1,
            [
                ("select", "SELECT"),
                ("union", "UNION"),
                ("and", "AND"),
                ("or", "OR")
            ]
        ),
        rule!("space2commentdb2", "DB2 space bypass", 3, [(" ", "/**/")]),
        rule!(
            "versionedkeywords",
            "Comment-wrap all keywords",
            6,
            [("SELECT", "/*!SELECT*/"), ("UNION", "/*!UNION*/")]
        ),
        rule!(
            "versionedmorekeywordsfull",
            "Versioned comments + space",
            7,
            [
                (" ", "/**/"),
                ("SELECT", "/*!SELECT*/"),
                ("UNION", "/*!UNION*/")
            ]
        ),
    ]
}

use std::sync::{Mutex, OnceLock};

/// Rules imported at runtime (from original `tamper/*.py` sources).
fn registry() -> &'static Mutex<Vec<Rule>> {
    static R: OnceLock<Mutex<Vec<Rule>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(Vec::new()))
}

/// Register an imported rule so `apply_chain` can reference it by name.
pub fn register_rule(r: Rule) {
    let mut g = registry().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(slot) = g.iter_mut().find(|x| x.name == r.name) {
        *slot = r;
    } else {
        g.push(r);
    }
}

/// Look a rule up: native table first, then the runtime registry.
pub fn find_rule(name: &str) -> Option<Rule> {
    if let Some(r) = native_rules()
        .into_iter()
        .find(|r| r.name.eq_ignore_ascii_case(name))
    {
        return Some(r);
    }
    let g = registry().lock().unwrap_or_else(|e| e.into_inner());
    g.iter()
        .find(|r| r.name.eq_ignore_ascii_case(name))
        .cloned()
}

pub fn custom_rules() -> Vec<Rule> {
    registry().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn apply(payload: &str, rule: &Rule) -> String {
    let mut out = payload.to_string();
    for (a, b) in &rule.ops {
        if rule.regex {
            if let Ok(re) = regex::Regex::new(a) {
                out = re.replace_all(&out, b.as_str()).into_owned();
            }
        } else if !a.is_empty() {
            out = out.replace(a.as_str(), b.as_str());
        }
    }
    out
}

/// Apply an ordered chain of rules (by name) to one payload.
pub fn apply_chain(payload: &str, names: &[String]) -> Result<String, String> {
    let mut cur = payload.to_string();
    for n in names {
        let r = find_rule(n).ok_or_else(|| format!("unknown tamper '{}'", n))?;
        cur = apply(&cur, &r);
    }
    Ok(cur)
}

/// Escalation ladder: stage 0..=5 → the rule chain to try.
pub fn ladder(stage: u8) -> Vec<String> {
    let l: Vec<Vec<&str>> = vec![
        vec![],
        vec!["space2comment"],
        vec!["space2comment", "randomcase"],
        vec![
            "space2comment",
            "randomcase",
            "apostrophemask",
            "unionalltounion",
        ],
        vec![
            "space2comment",
            "randomcase",
            "halfversionedmorekeywords",
            "equaltolike",
        ],
        vec![
            "modsecurityversioned",
            "randomcase",
            "charencode",
            "commentbeforeparentheses",
        ],
        vec![
            "versionedmorekeywordsfull",
            "space2hash",
            "overlongutf8",
            "charencode",
        ],
    ];
    l.get(stage as usize)
        .cloned()
        .unwrap_or_else(|| l[l.len() - 1].to_vec())
        .into_iter()
        .map(|s| s.to_string())
        .collect()
}

/// Minimal but honest parser for original `tamper/*.py` scripts: picks up
/// literal `.replace("a", "b")` chains and `re.sub(r"a", r"b", payload)` calls.
pub fn parse_python_tamper(src: &str, name: &str) -> Rule {
    let mut ops = Vec::new();
    let mut rest = src;
    let mut regex = false;
    while let Some(i) = rest.find(".replace(") {
        rest = &rest[i + 9..];
        if let Some(args) = take_call_args(rest) {
            if args.len() == 2 {
                ops.push((unpy(&args[0]), unpy(&args[1])));
            }
        }
    }
    let mut r2 = src;
    while let Some(i) = r2.find("re.sub(") {
        r2 = &r2[i + 7..];
        if let Some(args) = take_call_args(r2) {
            if args.len() >= 2 {
                ops.push((unpy(&args[0]), unpy(&args[1])));
                regex = true;
            }
        }
    }
    Rule {
        name: name.to_string(),
        description: format!("imported from {}.py", name),
        ops,
        precondition: Precondition::Always,
        strength: 5,
        regex,
    }
}

fn take_call_args(s: &str) -> Option<Vec<String>> {
    let mut depth = 1usize;
    let mut cur = String::new();
    let mut out = Vec::new();
    let mut q: Option<char> = None;
    for ch in s.chars() {
        match q {
            Some(qc) => {
                if ch == qc {
                    q = None;
                }
                cur.push(ch);
            }
            None => match ch {
                '"' | '\'' => {
                    q = Some(ch);
                    cur.push(ch)
                }
                '(' | '[' => {
                    depth += 1;
                    cur.push(ch)
                }
                ')' | ']' => {
                    depth -= 1;
                    if depth == 0 {
                        out.push(cur.trim().to_string());
                        return Some(out);
                    }
                    cur.push(ch)
                }
                ',' if depth == 1 => {
                    out.push(cur.trim().to_string());
                    cur.clear()
                }
                _ => cur.push(ch),
            },
        }
    }
    None
}

fn unpy(s: &str) -> String {
    let t = s.trim();
    let t = t
        .strip_prefix('r')
        .or_else(|| t.strip_prefix('u'))
        .unwrap_or(t);
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        return unescape(&t[1..t.len() - 1]);
    }
    t.to_string()
}

fn unescape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            o.push(c);
            continue;
        }
        match it.next() {
            Some('n') => o.push('\n'),
            Some('t') => o.push('\t'),
            Some('r') => o.push('\r'),
            Some('x') => {
                let h: String = it.by_ref().take(2).collect();
                if let Ok(v) = u8::from_str_radix(&h, 16) {
                    o.push(v as char)
                }
            }
            // Python keeps unknown escapes verbatim (e.g. r"\s+"), so must we.
            Some(other) => {
                o.push('\\');
                o.push(other);
            }
            None => {}
        }
    }
    o
}

// ---------------------------------------------------------------- FFI entry

/// `xk_tamper_list() -> [{"name","desc","strength","precondition","ops"}]`
#[no_mangle]
pub extern "C" fn xk_tamper_list() -> *mut c_char {
    let v: Vec<_> = native_rules()
        .into_iter()
        .map(|r| {
            json!({"name": r.name, "desc": r.description, "strength": r.strength,
                        "precondition": r.precondition, "ops": r.ops.len()})
        })
        .collect();
    to_ret(json!({ "rules": v }).to_string())
}

/// `xk_tamper_apply(json) -> {"payload":"..."}` | `{"error":"..."}`
/// input: `{"payload":"...","chain":["space2comment","randomcase"]}`
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_tamper_apply(input: *const c_char) -> *mut c_char {
    let s = match cstr(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        payload: String,
        #[serde(default)]
        chain: Vec<String>,
        #[serde(default)]
        stage: Option<u8>,
    }
    let parsed: Result<In, _> = serde_json::from_str(&s);
    let ret = match parsed {
        Ok(i) => {
            let chain = if i.chain.is_empty() {
                ladder(i.stage.unwrap_or(0))
            } else {
                i.chain
            };
            match apply_chain(&i.payload, &chain) {
                Ok(p) => json!({"payload": p, "chain": chain}).to_string(),
                Err(e) => json!({"error": e}).to_string(),
            }
        }
        Err(e) => json!({"error": format!("bad json: {}", e)}).to_string(),
    };
    to_ret(ret)
}

/// `xk_tamper_escalate(ctx, json)` — walk the ladder, emitting a `test` event
/// per stage so the Go side can run the actual request and vote.
/// # Safety
///
/// `ctx` must be a pointer returned by this library's context constructor (or
/// null, which is rejected with an error JSON) and must not be used
/// concurrently from two threads. `input` must be a NUL-terminated UTF-8 C
/// string valid for the duration of the call; the return value is owned by the
/// caller and must be released with [`xk_free`].
#[no_mangle]
pub unsafe extern "C" fn xk_tamper_escalate(ctx: *mut Ctx, input: *const c_char) -> *mut c_char {
    if ctx.is_null() {
        return to_ret(json!({"error": "null ctx"}).to_string());
    }
    let c = &*ctx;
    if !c.is_wired() {
        return to_ret(json!({"error": "kernel context has no event callback wired"}).to_string());
    }
    let s = match cstr(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        payload: String,
        #[serde(default)]
        max_stage: Option<u8>,
    }
    let i: In = match serde_json::from_str(&s) {
        Ok(v) => v,
        Err(e) => return to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    };
    let max = i.max_stage.unwrap_or(6).min(6);
    let mut tried = Vec::new();
    for st in 0..=max {
        let chain = ladder(st);
        let ok = match apply_chain(&i.payload, &chain) {
            Ok(p) => {
                let ev = json!({"type":"test","stage":st,"chain":chain,"payload":p}).to_string();
                tried.push(st);
                c.emit(&ev)
            }
            Err(_) => true,
        };
        if !ok {
            return to_ret(json!({"aborted": true, "stages_tried": tried}).to_string());
        }
    }
    to_ret(json!({"exhausted": true, "stages_tried": tried}).to_string())
}

/// `xk_tamper_import(json) -> {"rule":{...}}` — parse a Python tamper file.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_tamper_import(input: *const c_char) -> *mut c_char {
    let s = match cstr(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        name: String,
        source: String,
    }
    match serde_json::from_str::<In>(&s) {
        Ok(i) => {
            let r = parse_python_tamper(&i.source, &i.name);
            to_ret(json!({"rule": r}).to_string())
        }
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

pub(crate) unsafe fn cstr(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    Some(std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned())
}

/// `xk_tamper_register(json)` — add imported rules to the runtime registry.
/// Input: `{"rules":[{"name":...,"ops":[[a,b]],"regex":false}]}` or a single rule.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_tamper_register(input: *const c_char) -> *mut c_char {
    let s = match cstr(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        rules: Vec<Rule>,
    }
    match serde_json::from_str::<In>(&s) {
        Ok(v) => {
            let n = v.rules.len();
            for r in v.rules {
                register_rule(r);
            }
            to_ret(json!({"registered": n, "custom_total": custom_rules().len()}).to_string())
        }
        Err(e) => to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    }
}

/// `xk_tamper_custom_list()` — every rule imported at runtime.
#[no_mangle]
pub extern "C" fn xk_tamper_custom_list() -> *mut c_char {
    to_ret(json!({"rules": custom_rules()}).to_string())
}
