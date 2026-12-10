//! ParamSpider-style parameter discovery kernel.
//!
//! Takes raw URLs (typically thousands from the Wayback CDX API) and:
//!  * normalizes + deduplicates,
//!  * strips volatile values while keeping the parameter *shape*,
//!  * classifies every parameter by SQLi interest (high / medium / low),
//!  * ranks URLs so the highest-value targets are tested first.

use crate::ffi::to_ret;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::os::raw::c_char;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub url: String,
    pub host: String,
    pub path: String,
    pub params: Vec<String>,
    pub score: u8,
    pub priority: String,
    pub reasons: Vec<String>,
}

/// Parameters that historically map to DB-backed lookups.
const HIGH: &[&str] = &[
    "id",
    "pid",
    "uid",
    "gid",
    "nid",
    "sid",
    "cid",
    "tid",
    "rid",
    "fid",
    "aid",
    "bid",
    "did",
    "eid",
    "oid",
    "item",
    "itemid",
    "product",
    "productid",
    "cat",
    "catid",
    "category",
    "news",
    "newsid",
    "article",
    "articleid",
    "file",
    "filename",
    "doc",
    "document",
    "report",
    "invoice",
    "order",
    "orderid",
    "user",
    "userid",
    "member",
    "profile",
    "account",
    "acc",
    "record",
];
const MEDIUM: &[&str] = &[
    "search", "q", "query", "keyword", "keywords", "term", "filter", "sort", "orderby", "column",
    "field", "table", "type", "mode", "action", "do", "op", "lang", "locale", "redirect", "url",
    "next", "return", "callback", "json", "format", "input", "data", "value", "val", "name",
    "title", "date", "from", "to", "start", "end", "limit", "offset", "page", "pageid", "view",
    "detail", "num", "no", "row", "ref", "key", "code", "s",
];
/// Trackers and static assets: never worth a request.
const JUNK_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "fbclid",
    "gclid",
    "msclkid",
    "yclid",
    "_ga",
    "_gl",
    "ref_src",
    "mc_cid",
    "mc_eid",
    "igshid",
    "vero_id",
    "wickedid",
    "oly_enc_id",
    "oly_anon_id",
    "s_kwcid",
];
const STATIC_EXT: &[&str] = &[
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf",
    ".eot", ".map", ".mp4", ".webm", ".pdf", ".zip", ".gz", ".rar", ".7z", ".exe", ".dmg", ".apk",
    ".iso",
];

fn classify(param: &str) -> (u8, Option<String>) {
    let p = param.to_ascii_lowercase();
    let pl = p.as_str();
    if JUNK_PARAMS.contains(&pl) {
        return (0, Some("tracker".into()));
    }
    // Exact id-family match is the strongest single signal.
    if pl == "id" || pl == "_id" {
        return (75, Some("id param".into()));
    }
    // `contains()` would be cleaner but needs `str::as_str` on a `&str`
    // receiver, which is still unstable on our MSRV, so keep the iterator.
    #[allow(clippy::manual_contains)]
    let high_exact = HIGH.iter().any(|h| pl == *h);
    if high_exact {
        return (60, Some("high-value param".into()));
    }
    if HIGH.iter().any(|h| pl.ends_with(h) || pl.starts_with(h)) {
        return (50, Some("id-family param".into()));
    }
    if MEDIUM.iter().any(|m| pl == *m || pl.ends_with(m)) {
        return (35, Some("medium-value param".into()));
    }
    // Heuristic: numeric-ish suffix or short names still carry weight.
    if pl.ends_with("id") || pl.ends_with("_id") || pl.ends_with("no") || pl.ends_with("num") {
        return (50, Some("id-like param".into()));
    }
    (10, None)
}

fn split_url(u: &str) -> Option<(String, String, String, BTreeMap<String, String>)> {
    let parsed = url::Url::parse(u).ok()?;
    let host = parsed.host_str()?.to_string();
    let path = parsed.path().to_string();
    let mut kv = BTreeMap::new();
    for (k, v) in parsed.query_pairs() {
        kv.entry(k.to_string()).or_insert_with(|| v.to_string());
    }
    Some((host, path, parsed.scheme().to_string(), kv))
}

/// `xk_param_discover(json)` → `{"candidates":[...],"stats":{...}}`
/// Input: `{"urls":["..."],"min_score":20,"max":500,"dedupe_shape":true}`
/// # Safety
///
/// `input` must be a NUL-terminated UTF-8 C string that stays valid for the
/// duration of the call. The returned pointer is owned by the caller and must
/// be released with [`xk_free`]; it must not be passed to `free(3)`.
#[no_mangle]
pub unsafe extern "C" fn xk_param_discover(input: *const c_char) -> *mut c_char {
    let s = match crate::tamper::cstr(input) {
        Some(s) => s,
        None => return to_ret(json!({"error": "null input"}).to_string()),
    };
    #[derive(Deserialize)]
    struct In {
        urls: Vec<String>,
        #[serde(default)]
        min_score: Option<u8>,
        #[serde(default)]
        max: Option<usize>,
        #[serde(default = "t")]
        dedupe_shape: bool,
    }
    fn t() -> bool {
        true
    }
    let i: In = match serde_json::from_str(&s) {
        Ok(v) => v,
        Err(e) => return to_ret(json!({"error": format!("bad json: {}", e)}).to_string()),
    };
    let min_score = i.min_score.unwrap_or(15);
    let max = i.max.unwrap_or(1000);
    let mut seen_shape: BTreeSet<String> = BTreeSet::new();
    let mut seen_url: BTreeSet<String> = BTreeSet::new();
    let mut skipped_static = 0;
    let mut bad = 0;
    let mut dup = 0;
    let mut cands: Vec<Candidate> = Vec::new();

    for raw in &i.urls {
        let lower = raw.to_ascii_lowercase();
        if STATIC_EXT
            .iter()
            .any(|e| lower.split('?').next().unwrap_or("").ends_with(e))
        {
            skipped_static += 1;
            continue;
        }
        let (host, path, scheme, kv) = match split_url(raw) {
            Some(v) => v,
            None => {
                bad += 1;
                continue;
            }
        };
        if kv.is_empty() {
            continue;
        }
        let shape = format!(
            "{}{}?{}",
            host,
            path,
            kv.keys().cloned().collect::<Vec<_>>().join("&")
        );
        if i.dedupe_shape && !seen_shape.insert(shape) {
            dup += 1;
            continue;
        }
        let mut score = 0u16;
        let mut reasons = Vec::new();
        let mut params = Vec::new();
        let mut kept: Vec<String> = Vec::new();
        for (k, v) in &kv {
            let (sc, why) = classify(k);
            if sc == 0 {
                continue;
            }
            score = score.saturating_add(sc as u16);
            if let Some(w) = why {
                reasons.push(format!("{}: {}", k, w));
            }
            params.push(k.clone());
            // Keep the original value so the target behaves realistically,
            // but truncate absurd payloads.
            let val: String = v.chars().take(120).collect();
            kept.push(format!("{}={}", urlencode(k), urlencode(&val)));
        }
        if params.is_empty() {
            continue;
        }
        if !path.is_empty() && path.len() > 1 {
            score += 10; // deep paths usually mean app logic
            reasons.push("deep path".into());
        }
        let score = score.min(100) as u8;
        if score < min_score {
            continue;
        }
        let clean = format!("{}://{}{}?{}", scheme, host, path, kept.join("&"));
        if !seen_url.insert(clean.clone()) {
            dup += 1;
            continue;
        }
        let priority = if score >= 60 {
            "high"
        } else if score >= 35 {
            "medium"
        } else {
            "low"
        };
        cands.push(Candidate {
            url: clean,
            host,
            path,
            params,
            score,
            priority: priority.to_string(),
            reasons,
        });
    }

    // Highest score first, then shallowest path (cheaper to exercise).
    cands.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.path.len().cmp(&b.path.len()))
            .then(a.url.cmp(&b.url))
    });
    let total = cands.len();
    cands.truncate(max);
    let stats = json!({
        "input": i.urls.len(), "candidates": total, "returned": cands.len(),
        "duplicates": dup, "skipped_static": skipped_static, "invalid": bad,
    });
    to_ret(json!({"candidates": cands, "stats": stats}).to_string())
}

fn urlencode(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                o.push(b as char)
            }
            _ => o.push_str(&format!("%{:02X}", b)),
        }
    }
    o
}
