//! xqlmap kernel — Rust side of the hybrid engine.
//!
//! Layering:
//!   Go  (cmd/xqlmap)         orchestration, CLI, HTTP client, sessions, TUI
//!   Rust (this crate)        tamper · blind inference · WAF fingerprint ·
//!                            parameter discovery · probe verdicts · diffing
//!
//! All entry points are `extern "C"`, JSON in / JSON out, caller-owned heap
//! strings freed with [`xk_free`]. See `ffi.rs` for the ABI contract.

pub mod blind;
pub mod ffi;
pub mod os;
pub mod param;
pub mod probe;
pub mod sql;
pub mod tamper;
pub mod waf;

pub const KERNEL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[no_mangle]
pub extern "C" fn xk_version() -> *mut std::os::raw::c_char {
    ffi::to_ret(
        serde_json::json!({
            "name": "xqlmap-kernel",
            "version": KERNEL_VERSION,
            "modules": ["tamper","blind","waf","param","probe","sql"],
        })
        .to_string(),
    )
}

/// Self-test used by `xqlmap doctor` — proves the FFI link is live.
#[no_mangle]
pub extern "C" fn xk_selftest() -> *mut std::os::raw::c_char {
    let ok = tamper::apply_chain("1 UNION SELECT 1,2", &["space2comment".to_string()])
        .map(|p| p.contains("/**/"))
        .unwrap_or(false);
    ffi::to_ret(
        serde_json::json!({
            "ok": ok,
            "tamper_rules": tamper::native_rules().len(),
            "waf_signatures": waf::SIGS.len(),
            "version": KERNEL_VERSION,
        })
        .to_string(),
    )
}
