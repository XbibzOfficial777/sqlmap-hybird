//! Functional tests for the kernel — these are the same assertions the Go
//! `xqlmap selftest` command runs against the real FFI boundary.

use xqlmap_kernel::tamper;

#[test]
fn tamper_chain_applies_in_order() {
    let out = tamper::apply_chain(
        "1 UNION SELECT 1,2",
        &["space2comment".into(), "randomcase".into()],
    )
    .unwrap();
    assert!(out.contains("/**/"), "space2comment missing: {}", out);
    assert!(
        out.contains("UnIoN") || out.contains("/**/UnIoN"),
        "randomcase missing: {}",
        out
    );
}

#[test]
fn tamper_chain_rejects_unknown_rule() {
    assert!(tamper::apply_chain("1", &["does-not-exist".into()]).is_err());
}

#[test]
fn escalation_ladder_is_monotonic() {
    // Later stages must add transforms, never drop them.
    let l0 = tamper::ladder(0);
    let l1 = tamper::ladder(1);
    assert!(l0.is_empty() && !l1.is_empty());
    assert!(tamper::ladder(6).len() >= tamper::ladder(5).len());
}

#[test]
fn python_tamper_import_extracts_replace_chain() {
    let src = r#"
from lib.core.enums import PRIORITY
__priority__ = PRIORITY.NORMAL
def tamper(payload, **kwargs):
    payload = payload.replace(" ", "/**/")
    payload = payload.replace("UNION", "UnIoN")
    return payload
"#;
    let r = tamper::parse_python_tamper(src, "my_tamper");
    assert_eq!(r.ops.len(), 2);
    assert_eq!(r.ops[0], (" ".to_string(), "/**/".to_string()));
    assert_eq!(r.ops[1].1, "UnIoN");
    assert_eq!(tamper::apply("1 UNION 2", &r), "1/**/UnIoN/**/2");
}

#[test]
fn python_tamper_import_handles_regex() {
    let src = r#"def tamper(payload, **kwargs):
    import re
    return re.sub(r"\s+", "/**/", payload)
"#;
    let r = tamper::parse_python_tamper(src, "rx");
    assert!(r.regex);
    assert_eq!(tamper::apply("a   b", &r), "a/**/b");
}

#[test]
fn waf_detects_cloudflare_from_headers() {
    let json = serde_json::json!({
        "responses": [{
            "url": "https://x.test/", "status": 403,
            "headers": {"Server": "cloudflare", "CF-RAY": "8a1b2c"},
            "body": "<html>blocked</html>"
        }]
    })
    .to_string();
    let out = unsafe { cstr_call(xqlmap_kernel::waf::xk_waf_fingerprint, &json) };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["detected"], true);
    assert_eq!(v["waf"]["name"], "Cloudflare");
    assert!(!v["waf"]["bypass"].as_array().unwrap().is_empty());
}

#[test]
fn waf_detects_modsecurity_from_406_body() {
    let json = serde_json::json!({
        "responses": [{
            "url": "https://x.test/?id=1'", "status": 406,
            "headers": {"Server": "Apache"},
            "body": "Not Acceptable! ... ModSecurity ... blocked"
        }]
    })
    .to_string();
    let out = unsafe { cstr_call(xqlmap_kernel::waf::xk_waf_fingerprint, &json) };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["waf"]["name"], "ModSecurity");
}

#[test]
fn waf_clean_site_is_not_flagged() {
    let json = serde_json::json!({
        "responses": [{"url":"https://x.test/","status":200,"headers":{"Server":"nginx"},"body":"<html>hello</html>"}]
    })
    .to_string();
    let out = unsafe { cstr_call(xqlmap_kernel::waf::xk_waf_fingerprint, &json) };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["detected"], false);
}

#[test]
fn param_discovery_ranks_and_filters() {
    let urls = vec![
        "https://shop.test/product.php?id=9",
        "https://shop.test/product.php?id=10&utm_source=fb",
        "https://shop.test/static/app.js?v=3",
        "https://blog.test/article?slug=hello&page=2",
        "https://shop.test/product.php?id=11", // duplicate shape
    ];
    let json = serde_json::json!({"urls": urls}).to_string();
    let out = unsafe { cstr_call(xqlmap_kernel::param::xk_param_discover, &json) };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let c = v["candidates"].as_array().unwrap();
    assert!(c.len() >= 2, "expected candidates, got {}", v);
    assert_eq!(v["stats"]["skipped_static"], 1);
    assert!(v["stats"]["duplicates"].as_u64().unwrap() >= 1);
    // id-bearing product URL must outrank the blog page
    assert_eq!(c[0]["priority"], "high");
    assert!(c[0]["url"].as_str().unwrap().contains("product.php"));
    // tracker params are stripped, real ones kept
    for cand in c {
        let ps = cand["params"].to_string();
        assert!(!ps.contains("utm_source"), "tracker leaked: {}", ps);
    }
}

#[test]
fn probe_verdict_flags_length_differential() {
    let json = serde_json::json!({
        "results": [
            {"tag":"single-quote:true","status":200,"len":4200,"body_hash":111},
            {"tag":"single-quote:false","status":200,"len":1200,"body_hash":222},
            {"tag":"numeric:true","status":200,"len":4000,"body_hash":333},
            {"tag":"numeric:false","status":200,"len":3990,"body_hash":333}
        ]
    })
    .to_string();
    let out = unsafe { cstr_call(xqlmap_kernel::probe::xk_probe_verdict, &json) };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["best"]["tag"], "single-quote");
    assert_eq!(v["best"]["injectable"], true);
    let numeric = v["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["tag"] == "numeric")
        .unwrap();
    assert_eq!(
        numeric["injectable"], false,
        "stable page must not be injectable"
    );
}

#[test]
fn diff_similarity_works() {
    let json = serde_json::json!({"a":"hello world foo","b":"hello world bar"}).to_string();
    let out = unsafe { cstr_call(xqlmap_kernel::probe::xk_diff, &json) };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v["jaccard"].as_f64().unwrap() >= 0.5);
    assert_eq!(v["identical"], false);
}

#[test]
fn time_oracle_separates_real_delay_from_noise() {
    let jitter = vec![101.0, 99.0, 102.0, 98.0, 100.0];
    let delayed = vec![5100.0, 5080.0, 5120.0, 5090.0, 5110.0];
    let json = serde_json::json!({"baseline":jitter,"delayed":delayed,"expected_delay_ms":5000.0})
        .to_string();
    let out = unsafe { cstr_call(xqlmap_kernel::blind::xk_time_oracle, &json) };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["injectable"], true);
    assert!(v["t"].as_f64().unwrap() > 100.0);

    let noisy = vec![105.0, 95.0, 110.0, 90.0, 100.0];
    let json = serde_json::json!({"baseline":jitter,"delayed":noisy,"expected_delay_ms":5000.0})
        .to_string();
    let out = unsafe { cstr_call(xqlmap_kernel::blind::xk_time_oracle, &json) };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        v["injectable"], false,
        "noise must not be called injectable"
    );
}

#[test]
fn probe_matrix_is_well_formed() {
    let json = serde_json::json!({"param":"id","param_value":"1"}).to_string();
    let out = unsafe { cstr_call(xqlmap_kernel::probe::xk_probe_matrix, &json) };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let b = v["boundaries"].as_array().unwrap();
    assert!(b.len() >= 5);
    assert!(b
        .iter()
        .any(|x| x["value_true"].as_str().unwrap().contains("AND 1=1")));
}

#[test]
fn bad_json_is_an_error_not_a_crash() {
    let out = unsafe { cstr_call(xqlmap_kernel::tamper::xk_tamper_apply, "{not json") };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v.get("error").is_some());
}

/// Helper: call a JSON-in/JSON-out kernel function and copy the result into a
/// Rust String (mirrors what the Go side does).
unsafe fn cstr_call(
    f: unsafe extern "C" fn(*const std::os::raw::c_char) -> *mut std::os::raw::c_char,
    input: &str,
) -> String {
    let c = std::ffi::CString::new(input).unwrap();
    let p = f(c.as_ptr());
    let s = std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned();
    xqlmap_kernel::ffi::xk_free(p);
    s
}

#[test]
fn ffi_roundtrip_through_raw_pointers() {
    // Exactly the path Go uses: allocate, pass const char*, read, free.
    let p = xqlmap_kernel::tamper::xk_tamper_list();
    let out = unsafe {
        let s = std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned();
        xqlmap_kernel::ffi::xk_free(p);
        s
    };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let rules = v["rules"].as_array().unwrap();
    assert!(rules.len() > 30, "expected the native tamper set");
    assert!(rules
        .iter()
        .all(|r| r["name"].is_string() && r["strength"].is_number()));
}
