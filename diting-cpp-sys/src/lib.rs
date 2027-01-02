pub mod codec;

pub use codec::{Reader, Writer};

type CallFn = unsafe extern "C" fn(u32, *const u8, usize, *mut *mut u8, *mut usize) -> u32;

extern "C" {
    fn diting_cpp_free_bytes(pointer: *mut u8, length: usize);
    fn diting_cpp_name_call(
        opcode: u32,
        input: *const u8,
        input_len: usize,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> u32;
    fn diting_cpp_request_call(
        opcode: u32,
        input: *const u8,
        input_len: usize,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> u32;
    fn diting_cpp_sniffer_call(
        opcode: u32,
        input: *const u8,
        input_len: usize,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> u32;
    fn diting_cpp_dns_call(
        opcode: u32,
        input: *const u8,
        input_len: usize,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> u32;
}

unsafe fn invoke(func: CallFn, opcode: u32, input: &[u8]) -> Result<Vec<u8>, u32> {
    let mut out: *mut u8 = std::ptr::null_mut();
    let mut out_len: usize = 0;
    let status = func(
        opcode,
        input.as_ptr(),
        input.len(),
        &mut out as *mut *mut u8,
        &mut out_len as *mut usize,
    );
    if status != 0 {
        return Err(status);
    }
    let result = if out_len == 0 || out.is_null() {
        Vec::new()
    } else {
        std::slice::from_raw_parts(out, out_len).to_vec()
    };
    if !out.is_null() {
        diting_cpp_free_bytes(out, out_len);
    }
    Ok(result)
}

pub fn call_name(opcode: u32, input: &[u8]) -> Result<Vec<u8>, u32> {
    unsafe { invoke(diting_cpp_name_call, opcode, input) }
}

pub fn call_request(opcode: u32, input: &[u8]) -> Result<Vec<u8>, u32> {
    unsafe { invoke(diting_cpp_request_call, opcode, input) }
}

pub fn call_sniffer(opcode: u32, input: &[u8]) -> Result<Vec<u8>, u32> {
    unsafe { invoke(diting_cpp_sniffer_call, opcode, input) }
}

pub fn call_dns(opcode: u32, input: &[u8]) -> Result<Vec<u8>, u32> {
    unsafe { invoke(diting_cpp_dns_call, opcode, input) }
}
