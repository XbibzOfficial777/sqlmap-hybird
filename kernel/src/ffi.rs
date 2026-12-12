//! FFI boundary shared by every kernel module.
//!
//! Contract with the Go orchestrator (see `cmd/internal/kernel`):
//!  * Every function returns a **heap string** owned by Rust, freed via
//!    [`xk_free`]. Never `free()` it from Go.
//!  * A returned pointer is always valid UTF-8 JSON. Errors are encoded as
//!    `{"error":"..."}` so a single code path handles both cases.
//!  * `panic = "abort"`: a kernel panic aborts the host process, so entry
//!    points must validate user input (depth/length caps, checked
//!    arithmetic) instead of relying on unwinding across the boundary.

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

#[repr(C)]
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
        // Ownership contract: the host allocates `out` with malloc (e.g.
        // C.CString) and Rust frees it with the C allocator — never with
        // xk_free, which only frees Rust CString allocations.
        let s = if out.is_null() {
            None
        } else {
            Some(unsafe {
                String::from_utf8_lossy(std::slice::from_raw_parts(out as *const u8, out_len))
                    .into_owned()
            })
        };
        if !out.is_null() {
            unsafe { c_free(out as *mut std::os::raw::c_void) };
        }
        if rc != 0 {
            return None;
        }
        s
    }
}

extern "C" {
    #[link_name = "free"]
    fn c_free(p: *mut std::os::raw::c_void);
}

/// Convert a Rust string into a caller-owned heap buffer. CString::into_raw
/// pairs exactly with CString::from_raw in xk_free; the previous boxed-slice
/// scheme reconstructed the allocation by scanning for the first NUL, which
/// is UB if the payload ever contains an interior NUL.
pub fn to_ret(s: String) -> *mut c_char {
    match std::ffi::CString::new(s) {
        Ok(cs) => cs.into_raw(),
        Err(_) => std::ffi::CString::new("{\"error\":\"kernel produced invalid output\"}")
            .unwrap()
            .into_raw(),
    }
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
    drop(std::ffi::CString::from_raw(p));
}

const _: () = {
    assert!(std::mem::offset_of!(Ctx, events) == 0);
    assert!(std::mem::offset_of!(Ctx, http) == std::mem::size_of::<usize>());
    assert!(std::mem::offset_of!(Ctx, ud) == 2 * std::mem::size_of::<usize>());
};
