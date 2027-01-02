//! HTTP Host extraction wrapper. The parser lives in
//! `cpp/kernels/sniffer/http.cpp`.

use crate::bridge;
use crate::name::Candidates;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpHostState {
    None,
    NeedMore,
    Found,
}

pub const H2C_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const H2C_PREFACE_MARKER: &str = "h2c-preface.marker.invalid";
pub const MAX_HTTP_HEAD: usize = 8192;

pub fn is_h2c_preface(bytes: &[u8]) -> bool {
    bridge::is_h2c_preface(bytes)
}

pub fn looks_http_prefix(bytes: &[u8]) -> bool {
    bridge::looks_http_prefix(bytes)
}

pub fn parse_http_hosts(bytes: &[u8]) -> Candidates {
    bridge::parse_http_hosts(bytes)
}

pub fn parse_http_hosts_state(input: &[u8]) -> (Candidates, HttpHostState) {
    bridge::parse_http_hosts_state(input)
}

pub fn looks_like_http_request(bytes: &[u8]) -> bool {
    bridge::looks_like_http_request(bytes)
}

pub fn parse_http_host(bytes: &[u8]) -> &[u8] {
    bridge::parse_http_host(bytes)
}

pub fn go_trim_space_bytes(bytes: &[u8]) -> &[u8] {
    bridge::go_trim_space_bytes(bytes)
}

#[cfg(test)]
mod tests;
