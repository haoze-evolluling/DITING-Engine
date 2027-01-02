use crate::bridge;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainKind {
    Cname,
    Svcb,
}

impl ChainKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChainKind::Cname => "cname",
            ChainKind::Svcb => "svcb",
        }
    }

    pub fn code(self) -> u8 {
        match self {
            ChainKind::Cname => 0,
            ChainKind::Svcb => 1,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(ChainKind::Cname),
            1 => Some(ChainKind::Svcb),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainTarget {
    pub domain: String,
    pub kind: ChainKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseMeta {
    pub truncated: bool,
    pub rcode: u8,
    pub answer_count: u16,
    pub min_ttl: Option<u32>,
    pub negative_ttl: Option<u32>,
    pub answer_ttl_offsets: Vec<u16>,
    pub authority_ttl_offsets: Vec<u16>,
    pub chain_targets: Vec<ChainTarget>,
    pub ips: Vec<String>,
    pub resolved_ips: String,
    pub blocked: bool,
    pub has_ipv6_hints: bool,
}

pub fn parse_response(wire: &[u8]) -> Option<ResponseMeta> {
    bridge::parse_response(wire)
}

pub fn patch_response(wire: &[u8], offsets: &[u16], query_id: u16, ttl: u32) -> Option<Vec<u8>> {
    bridge::patch_response(wire, offsets, query_id, ttl)
}

pub fn patch_response_into(
    wire: &[u8],
    offsets: &[u16],
    query_id: u16,
    ttl: u32,
    out: &mut [u8],
) -> bool {
    if wire.len() < 12 || out.len() < wire.len() {
        return false;
    }
    let Some(patched) = bridge::patch_response(wire, offsets, query_id, ttl) else {
        return false;
    };
    if patched.len() != wire.len() {
        return false;
    }
    out[..wire.len()].copy_from_slice(&patched);
    true
}

pub fn format_ipv4(bytes: &[u8]) -> String {
    assert!(bytes.len() >= 4, "slice index out of range");
    bridge::format_ipv4(&bytes[..4])
}

pub fn format_ipv6(bytes: &[u8]) -> String {
    assert!(bytes.len() >= 16, "slice index out of range");
    bridge::format_ipv6(&bytes[..16])
}
