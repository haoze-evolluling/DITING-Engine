//! RFC 3492 punycode / UTS46 normalization wrapper. The implementation
//! lives in `cpp/kernels/name/name.cpp`.

pub fn to_punycode_name(value: &[u8]) -> Option<String> {
    crate::ffi::to_punycode_name(value)
}
