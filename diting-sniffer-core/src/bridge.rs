use diting_cpp_sys::{call_sniffer, Reader, Writer};

use crate::http::HttpHostState;
use crate::name::Candidates;
use crate::tls::{ClientHelloInfo, ClientHelloParse, SniState};
use crate::{Kind, Sniffed};

const OP_CLASSIFY: u32 = 0;
const OP_PARSE_CLIENT_HELLO: u32 = 1;
const OP_PARSE_CLIENT_HELLO_SNI: u32 = 2;
const OP_PARSE_TLS_SERVER_NAME_STATE: u32 = 3;
const OP_PARSE_TLS_SERVER_NAMES_STATE: u32 = 4;
const OP_PARSE_CLIENT_HELLO_CANDIDATES: u32 = 5;
const OP_PARSE_TLS_SERVER_NAME: u32 = 6;
const OP_IS_H2C_PREFACE: u32 = 8;
const OP_LOOKS_HTTP_PREFIX: u32 = 9;
const OP_PARSE_HTTP_HOSTS: u32 = 10;
const OP_PARSE_HTTP_HOSTS_STATE: u32 = 11;
const OP_LOOKS_LIKE_HTTP_REQUEST: u32 = 12;
const OP_PARSE_HTTP_HOST: u32 = 13;
const OP_GO_TRIM_SPACE_BYTES: u32 = 14;
const OP_IS_SNIFF_PORT: u32 = 15;
const OP_PAYLOAD_ENCODE: u32 = 16;
const OP_PAYLOAD_DECODE: u32 = 17;
const OP_CLEAN_HTTP_HOST: u32 = 18;
const OP_TRIM_SPACE: u32 = 19;

fn call_bytes(opcode: u32, bytes: &[u8]) -> Option<Vec<u8>> {
    let mut writer = Writer::new();
    writer.bytes(bytes);
    call_sniffer(opcode, &writer.data).ok()
}

fn decode_bool(output: &[u8]) -> bool {
    let mut reader = Reader::new(output);
    match reader.boolean() {
        Some(value) if reader.at_end() => value,
        _ => false,
    }
}

fn decode_optional_text(output: &[u8]) -> Option<String> {
    let mut reader = Reader::new(output);
    let value = reader.optional(|reader| reader.text())??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

fn decode_candidates(reader: &mut Reader<'_>) -> Option<Candidates> {
    let names = reader.list(|reader| reader.text())?;
    let mut candidates = Candidates::new();
    for name in names {
        candidates.add(&name);
    }
    Some(candidates)
}

fn decode_state(reader: &mut Reader<'_>) -> Option<SniState> {
    match reader.u8()? {
        0 => Some(SniState::NeedMore),
        1 => Some(SniState::None),
        2 => Some(SniState::Found),
        3 => Some(SniState::Ech),
        _ => None,
    }
}

fn decode_http_state(reader: &mut Reader<'_>) -> Option<HttpHostState> {
    match reader.u8()? {
        0 => Some(HttpHostState::None),
        1 => Some(HttpHostState::NeedMore),
        2 => Some(HttpHostState::Found),
        _ => None,
    }
}

fn decode_sniffed(output: &[u8]) -> Sniffed {
    let mut reader = Reader::new(output);
    let parsed = (|| {
        let kind = match reader.u8()? {
            0 => Kind::Unknown,
            1 => Kind::Tls,
            2 => Kind::Http,
            _ => return None,
        };
        let host = reader.bytes()?.to_vec();
        let candidates = reader.list(|reader| reader.text())?;
        let ech = reader.boolean()?;
        let incomplete = reader.boolean()?;
        let h2c = reader.boolean()?;
        if !reader.at_end() {
            return None;
        }
        Some(Sniffed {
            kind,
            host,
            candidates,
            ech,
            incomplete,
            h2c,
        })
    })();
    parsed.unwrap_or_else(|| Sniffed {
        kind: Kind::Unknown,
        host: Vec::new(),
        candidates: Vec::new(),
        ech: false,
        incomplete: false,
        h2c: false,
    })
}

pub(crate) fn classify(data: &[u8]) -> Sniffed {
    match call_bytes(OP_CLASSIFY, data) {
        Some(output) => decode_sniffed(&output),
        None => decode_sniffed(&[]),
    }
}

pub(crate) fn parse_client_hello(data: &[u8]) -> ClientHelloParse {
    let Some(output) = call_bytes(OP_PARSE_CLIENT_HELLO, data) else {
        return ClientHelloParse::Invalid;
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| match reader.u8()? {
        0 => Some(ClientHelloParse::NeedAtLeast(reader.u64()? as usize)),
        1 => {
            let server_name = reader.bytes()?.to_vec();
            let alpn_protocols = reader.list(|reader| Some(reader.bytes()?.to_vec()))?;
            Some(ClientHelloParse::Complete(ClientHelloInfo {
                server_name,
                alpn_protocols,
            }))
        }
        2 => Some(ClientHelloParse::Invalid),
        _ => None,
    })();
    match parsed {
        Some(value) if reader.at_end() => value,
        _ => ClientHelloParse::Invalid,
    }
}

fn decode_subspan<'a>(data: &'a [u8], output: &[u8]) -> &'a [u8] {
    let mut reader = Reader::new(output);
    let parsed = (|| {
        let offset = usize::try_from(reader.u64()?).ok()?;
        let length = usize::try_from(reader.u64()?).ok()?;
        if !reader.at_end() || offset > data.len() || length > data.len() - offset {
            return None;
        }
        Some(&data[offset..offset + length])
    })();
    parsed.unwrap_or(&[])
}

pub(crate) fn parse_client_hello_sni(record: &[u8]) -> &[u8] {
    match call_bytes(OP_PARSE_CLIENT_HELLO_SNI, record) {
        Some(output) => decode_subspan(record, &output),
        None => &[],
    }
}

pub(crate) fn parse_tls_server_name_state(data: &[u8]) -> (String, SniState) {
    let Some(output) = call_bytes(OP_PARSE_TLS_SERVER_NAME_STATE, data) else {
        return (String::new(), SniState::None);
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| Some((reader.text()?, decode_state(&mut reader)?)))();
    match parsed {
        Some(value) if reader.at_end() => value,
        _ => (String::new(), SniState::None),
    }
}

fn decode_candidates_state(output: &[u8]) -> (Candidates, SniState) {
    let mut reader = Reader::new(output);
    let parsed = (|| Some((decode_candidates(&mut reader)?, decode_state(&mut reader)?)))();
    match parsed {
        Some(value) if reader.at_end() => value,
        _ => (Candidates::new(), SniState::None),
    }
}

pub(crate) fn parse_tls_server_names_state(data: &[u8]) -> (Candidates, SniState) {
    match call_bytes(OP_PARSE_TLS_SERVER_NAMES_STATE, data) {
        Some(output) => decode_candidates_state(&output),
        None => (Candidates::new(), SniState::None),
    }
}

pub(crate) fn parse_client_hello_candidates(data: &[u8]) -> (Candidates, SniState) {
    match call_bytes(OP_PARSE_CLIENT_HELLO_CANDIDATES, data) {
        Some(output) => decode_candidates_state(&output),
        None => (Candidates::new(), SniState::None),
    }
}

pub(crate) fn parse_tls_server_name(data: &[u8]) -> Option<String> {
    let output = call_bytes(OP_PARSE_TLS_SERVER_NAME, data)?;
    decode_optional_text(&output)
}

pub(crate) fn is_h2c_preface(bytes: &[u8]) -> bool {
    call_bytes(OP_IS_H2C_PREFACE, bytes)
        .map(|output| decode_bool(&output))
        .unwrap_or(false)
}

pub(crate) fn looks_http_prefix(bytes: &[u8]) -> bool {
    call_bytes(OP_LOOKS_HTTP_PREFIX, bytes)
        .map(|output| decode_bool(&output))
        .unwrap_or(false)
}

pub(crate) fn parse_http_hosts(bytes: &[u8]) -> Candidates {
    let Some(output) = call_bytes(OP_PARSE_HTTP_HOSTS, bytes) else {
        return Candidates::new();
    };
    let mut reader = Reader::new(&output);
    match decode_candidates(&mut reader) {
        Some(value) if reader.at_end() => value,
        _ => Candidates::new(),
    }
}

pub(crate) fn parse_http_hosts_state(bytes: &[u8]) -> (Candidates, HttpHostState) {
    let Some(output) = call_bytes(OP_PARSE_HTTP_HOSTS_STATE, bytes) else {
        return (Candidates::new(), HttpHostState::None);
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| {
        Some((
            decode_candidates(&mut reader)?,
            decode_http_state(&mut reader)?,
        ))
    })();
    match parsed {
        Some(value) if reader.at_end() => value,
        _ => (Candidates::new(), HttpHostState::None),
    }
}

pub(crate) fn looks_like_http_request(bytes: &[u8]) -> bool {
    call_bytes(OP_LOOKS_LIKE_HTTP_REQUEST, bytes)
        .map(|output| decode_bool(&output))
        .unwrap_or(false)
}

pub(crate) fn parse_http_host(bytes: &[u8]) -> &[u8] {
    match call_bytes(OP_PARSE_HTTP_HOST, bytes) {
        Some(output) => decode_subspan(bytes, &output),
        None => &[],
    }
}

pub(crate) fn go_trim_space_bytes(bytes: &[u8]) -> &[u8] {
    match call_bytes(OP_GO_TRIM_SPACE_BYTES, bytes) {
        Some(output) => decode_subspan(bytes, &output),
        None => bytes,
    }
}

pub(crate) fn is_sniff_port(port: u16) -> bool {
    let mut writer = Writer::new();
    writer.u16(port);
    match call_sniffer(OP_IS_SNIFF_PORT, &writer.data) {
        Ok(output) => decode_bool(&output),
        Err(_) => false,
    }
}

pub(crate) fn payload_encode(kind: u8, host: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.u8(kind);
    writer.bytes(host);
    let Ok(output) = call_sniffer(OP_PAYLOAD_ENCODE, &writer.data) else {
        return Vec::new();
    };
    let mut reader = Reader::new(&output);
    match reader.bytes() {
        Some(bytes) if reader.at_end() => bytes.to_vec(),
        _ => Vec::new(),
    }
}

pub(crate) fn payload_decode(data: &[u8]) -> Result<u8, String> {
    let Some(output) = call_bytes(OP_PAYLOAD_DECODE, data) else {
        return Err("payload decode failed".to_string());
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| {
        Some(match reader.u8()? {
            0 => Ok(reader.u8()?),
            1 => Err(format!(
                "payload is {} bytes, expected at least 6",
                reader.u64()?
            )),
            2 => Err(format!(
                "payload layout {}, expected {}",
                reader.u8()?,
                crate::payload::LAYOUT_VERSION
            )),
            3 => Err(format!("payload kind {} is not a sniff kind", reader.u8()?)),
            4 => {
                let declared = reader.u64()?;
                let carried = reader.u64()?;
                Err(format!(
                    "payload declares {declared} host bytes, carries {carried}"
                ))
            }
            _ => return None,
        })
    })();
    match parsed {
        Some(value) if reader.at_end() => value,
        _ => Err("payload decode failed".to_string()),
    }
}

#[allow(dead_code)]
pub(crate) fn clean_http_host(value: &[u8]) -> Option<String> {
    let output = call_bytes(OP_CLEAN_HTTP_HOST, value)?;
    decode_optional_text(&output)
}

#[allow(dead_code)]
pub(crate) fn trim_space(value: &[u8]) -> &[u8] {
    match call_bytes(OP_TRIM_SPACE, value) {
        Some(output) => decode_subspan(value, &output),
        None => value,
    }
}
