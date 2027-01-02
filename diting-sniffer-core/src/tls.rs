//! TLS ClientHello parsing wrapper. The parser lives in
//! `cpp/kernels/sniffer/tls.cpp`.

use crate::bridge;
use crate::name::Candidates;

pub const ECH_EXTENSION_TYPE: u16 = 0xfe0d;
pub const ECH_LEGACY_EXTENSION_TYPE: u16 = 0xffce;
pub const MAX_CLIENT_HELLO_SIZE: usize = 64 * 1024;

pub use diting_name_core::{is_ech_public_name, ECH_PUBLIC_NAMES};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub server_name: Vec<u8>,
    pub alpn_protocols: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientHelloParse {
    NeedAtLeast(usize),
    Complete(ClientHelloInfo),
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniState {
    NeedMore,
    None,
    Found,
    Ech,
}

pub fn parse_client_hello(data: &[u8]) -> ClientHelloParse {
    bridge::parse_client_hello(data)
}

pub fn parse_client_hello_sni(record: &[u8]) -> &[u8] {
    bridge::parse_client_hello_sni(record)
}

pub fn parse_tls_server_name_state(data: &[u8]) -> (String, SniState) {
    bridge::parse_tls_server_name_state(data)
}

pub fn parse_tls_server_names_state(data: &[u8]) -> (Candidates, SniState) {
    bridge::parse_tls_server_names_state(data)
}

pub fn parse_client_hello_candidates(data: &[u8]) -> (Candidates, SniState) {
    bridge::parse_client_hello_candidates(data)
}

pub fn parse_tls_server_name(data: &[u8]) -> Option<String> {
    bridge::parse_tls_server_name(data)
}

#[cfg(test)]
#[path = "tls/incomplete.rs"]
mod incomplete_tests;

#[cfg(test)]
#[path = "tls/candidates.rs"]
mod candidate_tests;
