//! FFI boundary shared by every kernel module.
//!
//! Contract with the Go orchestrator (see `cmd/internal/kernel`):
//!  * Every function returns a **heap string** owned by Rust, freed via
//!    [`xk_free`]. Never `free()` it from Go.
//!  * A returned pointer is always valid UTF-8 JSON. Errors are encoded as
//!    `{"error":"..."}` so a single code path handles both cases.
//!  * No function panics across the boundary (`panic = "abort"` + catch_unwind
//!    guards on the entry points that touch user input).

use std::os::raw::c_char;

/// Progress/event callback. Return non-zero to request cancellation.
pub type EventCb =
    extern "C" fn(ud: *mut std::os::raw::c_void, event: *const c_char, len: usize) -> i32;
/// HTTP request executor implemented by the Go side.
pub type HttpCb = extern "C" fn(
    ud: *mut std::os::raw::c_void,
    req: *const c_char,
    req_len: usize,
    resp: *mut *mut c_char,
    resp_len: *mut usize,
) -> i32;

pub struct Ctx {
    /// `None` when the host passed a NULL function pointer (C can, Rust cannot).
    pub events: Option<EventCb>,
    pub http: Option<HttpCb>,
    pub ud: *mut std::os::raw::c_void,
}

impl Ctx {
    /// True when a host callback was actually installed. A context built by a
    /// caller that forgot to wire the callback must fail loudly, not jump to
    /// address zero (that crash is not catchable across the FFI boundary).
    pub fn is_wired(&self) -> bool {
        self.events.is_some()
    }

    pub fn emit(&self, event: &str) -> bool {
        self.emit_code(event) == 0
    }
    /// Emit and return the raw callback code: 0 = false/continue,
    /// 1 = true/stop, negative = error. Used by the blind-inference oracle.
    pub fn emit_code(&self, event: &str) -> i32 {
        match self.events {
            Some(cb) => cb(self.ud, event.as_ptr() as *const c_char, event.len()),
            None => -2, // "no callback installed"
        }
    }
    pub fn http_call(&self, req: &str) -> Option<String> {
        let cb = self.http?;
        let mut out: *mut c_char = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let rc = cb(
            self.ud,
            req.as_ptr() as *const c_char,
            req.len(),
            &mut out,
            &mut out_len,
        );
        if rc != 0 || out.is_null() {
            return None;
        }
        let s = unsafe {
            String::from_utf8_lossy(std::slice::from_raw_parts(out as *const u8, out_len))
                .into_owned()
        };
        unsafe { xk_free(out) };
        Some(s)
    }
}

/// Convert a Rust string into a caller-owned heap buffer.
pub fn to_ret(s: String) -> *mut c_char {
    let mut b = s.into_bytes();
    b.push(0);
    let boxed = b.into_boxed_slice();
    Box::into_raw(boxed) as *mut c_char
}

/// # Safety
///
/// `p` must be either null or a pointer previously returned by one of this
/// library's `-> *mut c_char` functions, and must not be freed twice.
#[no_mangle]
pub unsafe extern "C" fn xk_free(p: *mut c_char) {
    if p.is_null() {
        return;
    }
    // Recover the exact allocation (Vec<u8> with the extra NUL byte).
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    drop(Vec::from_raw_parts(p as *mut u8, len + 1, len + 1));
}
