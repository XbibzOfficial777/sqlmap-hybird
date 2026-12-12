//! High-concurrency HTTP prober.
//!
//! The Go side owns the HTTP client (keep-alive pools, TLS, proxies, cookies,
//! chunked/redirect handlers). Here we generate the *boundary* payload matrix
//! and consume per-request results to compute the boolean/differential verdicts
//! that injection detection needs — all vectorized in one pass instead of one
//! Python call per comparison.

use crate::ffi::to_ret;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::os::raw::c_char;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Boundary {
    pub tag: String,
    pub prefix: String,
    pub suffix: String,
    pub comment: String,
    pub true_tpl: String,
    pub false_tpl: String,
}

/// Boundary matrix, ordered by how often it lands in the wild.
pub fn boundaries() -> Vec<Boundary> {
    let b = |tag: &str, pre: &str, suf: &str, com: &str| Boundary {
        tag: tag.into(),
        prefix: pre.into(),
        suffix: suf.into(),
        comment: com.into(),
        true_tpl: format!("{}{} AND 1=1{}", pre, suf, com),
        false_tpl: format!("{}{} AND 1=2{}", pre, suf, com),
    };
    vec![
        b("single-quote", "'", "", "-- -"),
        b("double-quote", "\"", "", "-- -"),
        b("numeric", "", "", ""),
        b("sq-bracket", "'))", "", "-- -"),
        b("sq-paren", "'", ")", "-- -"),
        b("quote-and", "'", " AND '1'='1", ""),
        b("dq-and", "\"", " AND \"1\"=\"1", ""),
    ]
}

#[derive(Debug, Deserialize)]
pub struct ProbeResult {
    pub tag: String,
    #[serde(default)]
    pub status: u16,
    #[serde(default)]
    pub len: usize,
    #[serde(default)]
    pub body_hash: u64,
    #[serde(default)]
    pub elapsed_ms: f64,
    #[serde(default)]
    pub error: Option<String>,
}

/// `xk_probe_matrix(json)` → list of boundary specs the caller should fire.
/// Input: `{"param_value":"1","param":"id"}` — returns concrete true/false URLs
/// fragments ready to be substituted by the Go request layer.
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_probe_matrix(input: *const c_char) -> *mut c_char {
    let s = match crate::tamper::cstr(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        #[serde(default = "one")]
        param_value: String,
        #[serde(default)]
        param: String,
    }
    fn one() -> String {
        "1".into()
    }
    let i: In = match serde_json::from_str(&s) {
        Ok(v) => v,
        Err(e) => return to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    };
    // Likeliest boundary first for the value type: numeric values are
    // usually unquoted, text values usually quoted. Probing in the wrong
    // order only earns 500s and WAF noise.
    let numeric = i.param_value.trim().parse::<f64>().is_ok();
    let mut bs = boundaries();
    bs.sort_by_key(|b| {
        let rank = match b.tag.as_str() {
            "numeric" => 0,
            "single-quote" => 1,
            "double-quote" => 2,
            "sq-paren" => 3,
            "sq-bracket" => 4,
            "quote-and" => 5,
            _ => 6,
        };
        if numeric {
            rank
        } else if b.tag == "numeric" {
            7
        } else {
            rank
        }
    });
    let mut out = Vec::new();
    for b in bs {
        out.push(json!({
            "tag": b.tag,
            "param": i.param,
            "value_true": format!("{}{}", i.param_value, b.true_tpl),
            "value_false": format!("{}{}", i.param_value, b.false_tpl),
            "prefix": b.prefix, "suffix": b.suffix, "comment": b.comment,
            "original": i.param_value,
        }));
    }
    to_ret(json!({"boundaries": out}).to_string())
}

/// `xk_probe_verdict(json)` → which boundaries are injectable.
/// Input: `{"results":[{tag,status,len,body_hash,elapsed_ms,error}],"len_tolerance":32}`
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_probe_verdict(input: *const c_char) -> *mut c_char {
    let s = match crate::tamper::cstr(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        results: Vec<ProbeResult>,
        #[serde(default)]
        len_tolerance: Option<usize>,
    }
    let i: In = match serde_json::from_str(&s) {
        Ok(v) => v,
        Err(e) => return to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    };
    let tol = i.len_tolerance.unwrap_or(24);
    // Group true/false pairs by tag prefix ("single-quote:true"/":false").
    let mut groups: BTreeMap<String, (Option<&ProbeResult>, Option<&ProbeResult>)> =
        BTreeMap::new();
    for r in &i.results {
        let (base, kind) = match r.tag.rsplit_once(':') {
            Some(v) => v,
            None => (r.tag.as_str(), "true"),
        };
        let e = groups.entry(base.to_string()).or_insert((None, None));
        if kind == "false" {
            if e.1.is_none() {
                e.1 = Some(r);
            }
        } else if e.0.is_none() {
            e.0 = Some(r);
        }
    }
    let mut verdicts = Vec::new();
    for (tag, (t, f)) in groups {
        let (t, f) = match (t, f) {
            (Some(t), Some(f)) => (t, f),
            _ => continue,
        };
        if t.error.is_some() || f.error.is_some() {
            verdicts.push(json!({"tag": tag, "injectable": false, "reason": "request error"}));
            continue;
        }
        let len_diff = (t.len as i64 - f.len as i64).unsigned_abs() as usize;
        let hash_diff = t.body_hash != f.body_hash;
        let status_diff = t.status != f.status;
        // A status difference alone (200 vs 403/500) is what WAFs and error
        // pages produce for any malformed input; it only counts when the
        // body also separates beyond tolerance.
        let injectable = len_diff > tol && hash_diff;
        let confidence = if injectable && status_diff {
            95
        } else if len_diff > tol * 4 {
            85
        } else if len_diff > tol {
            65
        } else {
            10
        };
        verdicts.push(json!({
            "tag": tag, "injectable": injectable, "confidence": confidence,
            "len_diff": len_diff, "true_len": t.len, "false_len": f.len,
            "status_true": t.status, "status_false": f.status,
            "elapsed_true_ms": t.elapsed_ms, "elapsed_false_ms": f.elapsed_ms,
        }));
    }
    verdicts.sort_by_key(|v| -(v.get("confidence").and_then(|c| c.as_i64()).unwrap_or(0)));
    let best = verdicts.first().cloned();
    to_ret(json!({"verdicts": verdicts, "best": best}).to_string())
}

/// `xk_diff(json)` — similarity between two response bodies (used for
/// page-stability checks and content-based false-positive filtering).
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_diff(input: *const c_char) -> *mut c_char {
    let s = match crate::tamper::cstr(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        a: String,
        b: String,
    }
    let i: In = match serde_json::from_str(&s) {
        Ok(v) => v,
        Err(e) => return to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    };
    let ta: Vec<&str> = i.a.split_whitespace().collect();
    let tb: Vec<&str> = i.b.split_whitespace().collect();
    let (sa, sb): (
        std::collections::BTreeSet<&str>,
        std::collections::BTreeSet<&str>,
    ) = (ta.iter().copied().collect(), tb.iter().copied().collect());
    let inter = sa.intersection(&sb).count();
    let union = sa.union(&sb).count().max(1);
    let jaccard = inter as f64 / union as f64;
    to_ret(
        json!({
            "jaccard": jaccard,
            "identical": i.a == i.b,
            "len_a": i.a.len(), "len_b": i.b.len(),
            "tokens_a": ta.len(), "tokens_b": tb.len(),
            "similar": i.a == i.b || jaccard > 0.85,
        })
        .to_string(),
    )
}
