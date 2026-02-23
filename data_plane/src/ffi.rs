use std::os::raw::{c_int, c_uchar};

unsafe extern "C" {
    pub fn c_fast_scan(data: *const c_uchar, len: usize) -> c_int;
}
pub fn c_scan_ffi(buf: &[u8], len: usize) -> bool {
    unsafe { c_fast_scan(buf.as_ptr(), len) != 0 }
}
