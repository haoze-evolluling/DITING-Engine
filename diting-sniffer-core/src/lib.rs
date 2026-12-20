mod ffi;
pub mod http;
mod name;
pub mod payload;
pub mod ports;
pub mod tls;

pub use http::{
    go_trim_space_bytes, is_h2c_preface, looks_http_prefix, looks_like_http_request,
    parse_http_host, parse_http_hosts, parse_http_hosts_state, HttpHostState, H2C_PREFACE,
    H2C_PREFACE_MARKER, MAX_HTTP_HEAD,
};
pub use ports::{is_sniff_port, PROBE_MAX_BYTES, SNI_PORTS};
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
    /// The payload is a split start: a ClientHello or HTTP request
    /// whose remaining bytes have not arrived yet. Callers must not
    /// pin an allow verdict on what is visible; when their buffer cap
    /// is reached they judge the candidates collected so far.
    pub incomplete: bool,
    /// An h2c prior-knowledge preface: `:authority` lives in an HPACK
    /// frame this parser cannot read, so there is no host to judge.
    pub h2c: bool,
}

impl Sniffed {
    fn unknown() -> Sniffed {
        Sniffed {
            kind: Kind::Unknown,
            host: Vec::new(),
            candidates: Vec::new(),
            ech: false,
            incomplete: false,
            h2c: false,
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
            incomplete: state == SniState::NeedMore,
            h2c: false,
        };
    }
    if http::looks_http_prefix(data) {
        return classify_http(data);
    }
    Sniffed::unknown()
}

/// HTTP classification for payloads that begin like a request. The
/// h2c marker is dropped from the candidates (it is not a hostname)
/// but reported through `h2c`. A split request with a candidate, or
/// one whose request line is visibly in progress, is `NeedMore` and
/// `incomplete`; the caller waits for the rest instead of pinning a
/// verdict on a fragment.
fn classify_http(data: &[u8]) -> Sniffed {
    if http::is_h2c_preface(data) {
        // `:authority` is in an HPACK frame; nothing to judge here.
        return Sniffed {
            h2c: true,
            ..Sniffed::unknown()
        };
    }
    let (candidates, state) = http::parse_http_hosts_state(data);
    match state {
        HttpHostState::Found => {
            let names: Vec<String> = candidates.iter().map(str::to_owned).collect();
            let host = names
                .first()
                .map_or_else(Vec::new, |name| name.as_bytes().to_vec());
            Sniffed {
                kind: Kind::Http,
                host,
                candidates: names,
                ech: false,
                incomplete: false,
                h2c: false,
            }
        }
        HttpHostState::NeedMore => {
            // Candidates collected so far ride along, and a payload
            // whose request line already has a separator (or a
            // candidate) is visibly an HTTP request in progress. A
            // lone token could be any short alphabetic protocol, so it
            // is reported without asking the caller to wait.
            let in_progress = !candidates.is_empty()
                || data
                    .iter()
                    .take(http::MAX_HTTP_HEAD)
                    .any(|&byte| byte == b' ' || byte == b'\t');
            if !in_progress {
                return Sniffed::unknown();
            }
            let mut sniffed = Sniffed::unknown();
            sniffed.incomplete = true;
            sniffed.candidates = candidates.iter().map(str::to_owned).collect();
            sniffed.host = sniffed
                .candidates
                .first()
                .map_or_else(Vec::new, |name| name.as_bytes().to_vec());
            if !sniffed.candidates.is_empty() {
                sniffed.kind = Kind::Http;
            }
            sniffed
        }
        HttpHostState::None => Sniffed::unknown(),
    }
}
