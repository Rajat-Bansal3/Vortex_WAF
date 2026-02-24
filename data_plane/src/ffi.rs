use std::os::raw::{c_int, c_uchar};

unsafe extern "C" {
    pub fn c_fast_scan(data: *const c_uchar, len: usize) -> c_int;
    fn normalise_data(data: *mut c_uchar, len: usize) -> usize;
}

pub fn c_scan_ffi(buf: &[u8]) -> bool {
    let len = buf.len();
    unsafe { c_fast_scan(buf.as_ptr(), len) != 0 }
}

pub fn normalise_buffer(buf: &mut [u8]) -> &[u8] {
    unsafe {
        let new_len = normalise_data(buf.as_mut_ptr(), buf.len());
        &buf[..new_len]
    }
}
