use std::os::raw::c_char;

#[repr(C)]
pub struct GreeterHost;

unsafe extern "C" {
    pub unsafe fn greeter_new() -> *mut GreeterHost;
    pub unsafe fn greeter_hello(g: *mut GreeterHost, name: *const c_char);
    pub unsafe fn greeter_free(g: *mut GreeterHost);
}
