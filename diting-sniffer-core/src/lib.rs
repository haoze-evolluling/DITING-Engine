mod ffi;
pub mod http;
mod name;
pub mod payload;
pub mod tls;

pub use http::{go_trim_space_bytes, looks_like_http_request, parse_http_host};
pub use tls::{
    is_ech_public_name, parse_client_hello, parse_client_hello_sni, parse_tls_server_name,
    parse_tls_server_name_state, parse_tls_server_names_state, ClientHelloInfo, ClientHelloParse,
    SniState, ECH_EXTENSION_TYPE, ECH_LEGACY_EXTENSION_TYPE, ECH_PUBLIC_NAMES,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Unknown = payload::KIND_UNKNOWN,
    Tls = payload::KIND_TLS,
    Http = payload::KIND_HTTP,
}

impl Kind {
    pub fn from_u8(value: u8) -> Option<Kind> {
        match value {
            payload::KIND_UNKNOWN => Some(Kind::Unknown),
            payload::KIND_TLS => Some(Kind::Tls),
            payload::KIND_HTTP => Some(Kind::Http),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sniffed {
    pub kind: Kind,
    /// First normalized hostname, as bytes, for the FFI payload.
    pub host: Vec<u8>,
    /// Every distinct hostname candidate (at most 8), normalized.
    pub candidates: Vec<String>,
    /// The hello carried an encrypted_client_hello extension, so the
    /// candidates are outer public names rather than the real host.
    pub ech: bool,
}

impl Sniffed {
    fn unknown() -> Sniffed {
        Sniffed {
            kind: Kind::Unknown,
            host: Vec::new(),
            candidates: Vec::new(),
            ech: false,
        }
    }
}

/// Classifies one packet payload and extracts every hostname candidate.
pub fn classify(data: &[u8]) -> Sniffed {
    if data.len() >= 3 && data[0] == 0x16 && data[1] == 0x03 {
        let (candidates, state) = parse_tls_server_names_state(data);
        let names: Vec<String> = candidates.iter().map(str::to_owned).collect();
        let host = names
            .first()
            .map_or_else(Vec::new, |name| name.as_bytes().to_vec());
        return Sniffed {
            kind: Kind::Tls,
            host,
            candidates: names,
            ech: state == SniState::Ech,
        };
    }
    if looks_like_http_request(data) {
        let host = parse_http_host(data).to_vec();
        let candidates = if host.is_empty() {
            Vec::new()
        } else {
            vec![String::from_utf8_lossy(&host).into_owned()]
        };
        return Sniffed {
            kind: Kind::Http,
            host,
            candidates,
            ech: false,
        };
    }
    Sniffed::unknown()
}
