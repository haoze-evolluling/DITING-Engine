//! TLS ClientHello parsing: SNI candidates (tri-state) and ALPN.
//! Ported from nora-adblock 1.7.0 (GPL-3.0) `rust/packet/src/tls.rs`
//! and `fresh.rs`, with ALPN extraction from the previous local parser
//! kept intact.
//!
//! The parser distinguishes "not enough bytes yet" from "complete
//! hello, definitively no SNI": the MITM peer must wait in the former
//! case and must not treat the latter as a missing name. Handshake bytes
//! are reassembled across TLS records, and every `server_name` entry is
//! returned as a candidate so a parser differential cannot hide a name.

use crate::name::{clean_sni_name, Candidates};

const SNI_EXTENSION: u16 = 0x0000;
const ALPN_EXTENSION: u16 = 0x0010;

/// `encrypted_client_hello` (RFC 9849): the outer server_name is only
/// the public name, so it is not the real hostname.
pub const ECH_EXTENSION_TYPE: u16 = 0xfe0d;
/// Early draft `encrypted_server_name` extension code, still sent by
/// older clients: the outer name is likewise public only.
pub const ECH_LEGACY_EXTENSION_TYPE: u16 = 0xffce;

/// Largest ClientHello accepted from the network or handed to the
/// engine. Bigger input is rejected as `Invalid`.
pub const MAX_CLIENT_HELLO_SIZE: usize = 64 * 1024;

/// Well-known ECH outer names. They are shared by many sites, so a
/// block matching one of them must never close the whole ECH site.
/// The table and matcher live in `diting-name-core` so the DNS `ech=`
/// path judges with the same list.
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

/// Result of the candidate parser. `Ech` means the hello carries an
/// encrypted_client_hello extension: the candidates are outer public
/// names, to be judged block-only and never learned as real hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniState {
    /// Incomplete record or handshake: wait for more bytes.
    NeedMore,
    /// Complete ClientHello (or non-TLS) with no usable SNI.
    None,
    /// `server_name` extracted.
    Found,
    /// ECH extension present; candidates are outer public names.
    Ech,
}

/// Parses a ClientHello spread across one or more TLS records,
/// returning the first SNI plus ALPN when the hello is complete.
pub fn parse_client_hello(data: &[u8]) -> ClientHelloParse {
    if data.len() > MAX_CLIENT_HELLO_SIZE {
        return ClientHelloParse::Invalid;
    }
    let mut record_at = 0usize;
    let mut handshake = Vec::new();
    let mut expected_handshake = None;
    loop {
        if data.len().saturating_sub(record_at) < 5 {
            return ClientHelloParse::NeedAtLeast(record_at.saturating_add(5));
        }
        if data[record_at] != 0x16 || data[record_at + 1] != 0x03 {
            return ClientHelloParse::Invalid;
        }
        let record_len = usize::from(u16::from_be_bytes([
            data[record_at + 3],
            data[record_at + 4],
        ]));
        if record_len == 0 || record_len + record_at + 5 > MAX_CLIENT_HELLO_SIZE {
            return ClientHelloParse::Invalid;
        }
        let body_at = record_at + 5;
        let available = data.len().saturating_sub(body_at).min(record_len);
        handshake.extend_from_slice(&data[body_at..body_at + available]);
        if handshake.len() >= 4 && expected_handshake.is_none() {
            if handshake[0] != 0x01 {
                return ClientHelloParse::Invalid;
            }
            expected_handshake = Some(
                4 + ((usize::from(handshake[1])) << 16)
                    + ((usize::from(handshake[2])) << 8)
                    + usize::from(handshake[3]),
            );
            if expected_handshake.unwrap() > MAX_CLIENT_HELLO_SIZE {
                return ClientHelloParse::Invalid;
            }
        }
        if expected_handshake.is_some_and(|expected| handshake.len() >= expected) {
            let expected = expected_handshake.unwrap_or(0);
            return parse_handshake(&handshake[4..expected]);
        }
        if available < record_len {
            return ClientHelloParse::NeedAtLeast(body_at + record_len);
        }
        record_at = body_at + record_len;
        if record_at >= data.len() && handshake.len() < expected_handshake.unwrap_or(usize::MAX) {
            return ClientHelloParse::NeedAtLeast(record_at + 5);
        }
    }
}

fn parse_handshake(ch: &[u8]) -> ClientHelloParse {
    let mut position = 0usize;
    if !skip(ch, &mut position, 2 + 32)
        || !skip_u8_vec(ch, &mut position)
        || !skip_u16_vec(ch, &mut position)
        || !skip_u8_vec(ch, &mut position)
    {
        return ClientHelloParse::Invalid;
    }
    if ch.len().saturating_sub(position) < 2 {
        return ClientHelloParse::Invalid;
    }
    let extension_len = usize::from(u16_at(ch, position));
    position += 2;
    if extension_len != ch.len().saturating_sub(position) {
        return ClientHelloParse::Invalid;
    }
    let end = position + extension_len;
    let mut info = ClientHelloInfo {
        server_name: Vec::new(),
        alpn_protocols: Vec::new(),
    };
    while position < end {
        if end - position < 4 {
            return ClientHelloParse::Invalid;
        }
        let kind = u16_at(ch, position);
        let len = usize::from(u16_at(ch, position + 2));
        position += 4;
        if end - position < len {
            return ClientHelloParse::Invalid;
        }
        let extension = &ch[position..position + len];
        if kind == SNI_EXTENSION {
            if extension.len() < 2 || usize::from(u16_at(extension, 0)) != extension.len() - 2 {
                return ClientHelloParse::Invalid;
            }
            let mut cursor = 2;
            while cursor < extension.len() {
                if extension.len() - cursor < 3 {
                    return ClientHelloParse::Invalid;
                }
                let name_type = extension[cursor];
                let name_len = usize::from(u16_at(extension, cursor + 1));
                cursor += 3;
                if extension.len() - cursor < name_len {
                    return ClientHelloParse::Invalid;
                }
                if name_type == 0 && info.server_name.is_empty() {
                    info.server_name = extension[cursor..cursor + name_len].to_vec();
                }
                cursor += name_len;
            }
        } else if kind == ALPN_EXTENSION {
            if extension.len() < 2
                || usize::from(u16_at(extension, 0)) != extension.len() - 2
                || extension.len() == 2
            {
                return ClientHelloParse::Invalid;
            }
            let mut cursor = 2;
            while cursor < extension.len() {
                let len = usize::from(extension[cursor]);
                cursor += 1;
                if len == 0 || extension.len() - cursor < len {
                    return ClientHelloParse::Invalid;
                }
                info.alpn_protocols
                    .push(extension[cursor..cursor + len].to_vec());
                cursor += len;
            }
        }
        position += len;
    }
    ClientHelloParse::Complete(info)
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}
fn skip(data: &[u8], at: &mut usize, len: usize) -> bool {
    if data.len().saturating_sub(*at) < len {
        return false;
    }
    *at += len;
    true
}
fn skip_u8_vec(data: &[u8], at: &mut usize) -> bool {
    if data.len().saturating_sub(*at) < 1 {
        return false;
    }
    let len = usize::from(data[*at]);
    *at += 1;
    skip(data, at, len)
}
fn skip_u16_vec(data: &[u8], at: &mut usize) -> bool {
    if data.len().saturating_sub(*at) < 2 {
        return false;
    }
    let len = usize::from(u16_at(data, *at));
    *at += 2;
    skip(data, at, len)
}

/// Compatibility API used by existing callers and the C ABI. Keeps the
/// historical tolerant single-record behavior and returns the first
/// valid SNI entry.
pub fn parse_client_hello_sni(record: &[u8]) -> &[u8] {
    if record.len() < 5 || record[0] != 0x16 {
        return &[];
    }
    let record_len = usize::from(u16::from_be_bytes([record[3], record[4]])).min(record.len() - 5);
    let body = &record[5..5 + record_len];
    if body.len() < 4 || body[0] != 0x01 {
        return &[];
    }
    let ch = &body[4..];
    if ch.len() < 35 {
        return &[];
    }
    let mut position = 34usize;
    let session_len = usize::from(ch[position]);
    position += 1 + session_len;
    if position + 2 > ch.len() {
        return &[];
    }
    let cipher_len = usize::from(u16::from_be_bytes([ch[position], ch[position + 1]]));
    position += 2 + cipher_len;
    if position + 1 > ch.len() {
        return &[];
    }
    let compression_len = usize::from(ch[position]);
    position += 1 + compression_len;
    if position + 2 > ch.len() {
        return &[];
    }
    let extension_len = usize::from(u16::from_be_bytes([ch[position], ch[position + 1]]));
    position += 2;
    let extension_end = position.saturating_add(extension_len).min(ch.len());
    while extension_end.saturating_sub(position) >= 4 {
        let kind = u16::from_be_bytes([ch[position], ch[position + 1]]);
        let len = usize::from(u16::from_be_bytes([ch[position + 2], ch[position + 3]]));
        position += 4;
        if extension_end.saturating_sub(position) < len {
            return &[];
        }
        if kind == SNI_EXTENSION {
            let extension = &ch[position..position + len];
            if extension.len() < 5 {
                return &[];
            }
            let list_len = usize::from(u16::from_be_bytes([extension[0], extension[1]]));
            if list_len + 2 > extension.len() || extension[2] != 0 {
                return &[];
            }
            let name_len = usize::from(u16::from_be_bytes([extension[3], extension[4]]));
            if name_len + 5 > extension.len() {
                return &[];
            }
            return &extension[5..5 + name_len];
        }
        position += len;
    }
    &[]
}

/// Parses a ClientHello and returns the first SNI candidate plus the
/// tri-state.
pub fn parse_tls_server_name_state(data: &[u8]) -> (String, SniState) {
    let (candidates, state) = parse_tls_server_names_state(data);
    (candidates.first, state)
}

/// Parses every distinct server_name candidate across TLS records.
///
/// A complete hello with a malformed extension tail keeps the names
/// already read; a second complete ClientHello in the same flight
/// contributes its candidates too; TLS 1.3 middlebox-compat
/// ChangeCipherSpec records are skipped while reassembling.
pub fn parse_tls_server_names_state(data: &[u8]) -> (Candidates, SniState) {
    if data.len() > MAX_CLIENT_HELLO_SIZE {
        return (Candidates::new(), SniState::None);
    }
    let mut data = data;
    if data.len() < 5 {
        if data.is_empty() || data[0] == 0x16 {
            return (Candidates::new(), SniState::NeedMore);
        }
        return (Candidates::new(), SniState::None);
    }
    if data[0] != 0x16 {
        return (Candidates::new(), SniState::None);
    }
    // Fast path: the whole handshake in the first record (the norm).
    let record_len = usize::from(u16_at(data, 3));
    if record_len <= 18432 && data.len() - 5 >= record_len && record_len >= 4 {
        let total = 4 + ((data[6] as usize) << 16 | (data[7] as usize) << 8 | data[8] as usize);
        if total <= record_len {
            let (mut candidates, mut state) = parse_client_hello_candidates(&data[5..5 + total]);
            let mut rest = &data[5 + record_len..];
            while rest.len() >= 5 && rest[0] == 0x16 {
                let next_len = usize::from(u16_at(rest, 3));
                if next_len > 18432 || rest.len() - 5 < next_len || next_len < 4 {
                    break;
                }
                let next_total =
                    4 + ((rest[6] as usize) << 16 | (rest[7] as usize) << 8 | rest[8] as usize);
                if next_total > next_len {
                    break;
                }
                let (more, next_state) = parse_client_hello_candidates(&rest[5..5 + next_total]);
                if next_state == SniState::Ech && state != SniState::Ech {
                    state = SniState::Ech;
                }
                candidates.add_all(&more);
                if state == SniState::None && !candidates.first.is_empty() {
                    state = SniState::Found;
                }
                rest = &rest[5 + next_len..];
            }
            return (candidates, state);
        }
    }
    // Reassemble the handshake payload across records.
    let mut handshake: Vec<u8> = Vec::new();
    while data.len() >= 5 {
        if data[0] == 0x14 {
            // TLS 1.3 middlebox-compat ChangeCipherSpec carries no
            // handshake bytes.
            let len = usize::from(u16_at(data, 3));
            if len > 18432 {
                return (Candidates::new(), SniState::None);
            }
            if data.len() - 5 < len {
                handshake.extend_from_slice(&data[5..]);
                return (partial_candidates(&handshake), SniState::NeedMore);
            }
            data = &data[5 + len..];
            continue;
        }
        if data[0] != 0x16 {
            return (Candidates::new(), SniState::None);
        }
        let len = usize::from(u16_at(data, 3));
        if len > 18432 {
            return (Candidates::new(), SniState::None);
        }
        if data.len() - 5 < len {
            handshake.extend_from_slice(&data[5..]);
            return (partial_candidates(&handshake), SniState::NeedMore);
        }
        handshake.extend_from_slice(&data[5..5 + len]);
        data = &data[5 + len..];
        if handshake.len() >= 4 {
            let total = 4
                + ((handshake[1] as usize) << 16
                    | (handshake[2] as usize) << 8
                    | handshake[3] as usize);
            if total > 65536 {
                return (Candidates::new(), SniState::None);
            }
            if handshake.len() >= total {
                handshake.truncate(total);
                break;
            }
        }
        if data.is_empty() {
            return (partial_candidates(&handshake), SniState::NeedMore);
        }
    }
    if handshake.len() < 4 {
        return (Candidates::new(), SniState::NeedMore);
    }
    let total =
        4 + ((handshake[1] as usize) << 16 | (handshake[2] as usize) << 8 | handshake[3] as usize);
    if handshake.len() < total {
        return (partial_candidates(&handshake), SniState::NeedMore);
    }
    parse_client_hello_candidates(&handshake[..total])
}

/// Best-effort candidate extraction from a handshake prefix that is still
/// waiting for the rest of the ClientHello. The caller keeps the `NeedMore`
/// state, but a complete SNI extension already present in the prefix must
/// still be visible to policy checks instead of being replayed unjudged.
fn partial_candidates(handshake: &[u8]) -> Candidates {
    if handshake.len() < 4 || handshake[0] != 0x01 {
        return Candidates::new();
    }
    parse_client_hello_candidates(handshake).0
}

/// Parses a complete ClientHello handshake message into candidates.
/// Every structural failure is `None` (never `NeedMore`) once the
/// message is complete.
pub fn parse_client_hello_candidates(data: &[u8]) -> (Candidates, SniState) {
    if data.len() < 4 + 2 + 32 || data[0] != 0x01 {
        return (Candidates::new(), SniState::None);
    }
    let mut offset = 4 + 2 + 32;
    if offset + 1 > data.len() {
        return (Candidates::new(), SniState::None);
    }
    let session_len = data[offset] as usize;
    offset += 1 + session_len;
    if offset + 2 > data.len() {
        return (Candidates::new(), SniState::None);
    }
    let cipher_len = usize::from(u16_at(data, offset));
    offset += 2 + cipher_len;
    if offset + 1 > data.len() {
        return (Candidates::new(), SniState::None);
    }
    let compression_len = data[offset] as usize;
    offset += 1 + compression_len;
    if offset + 2 > data.len() {
        return (Candidates::new(), SniState::None);
    }
    let extension_total = usize::from(u16_at(data, offset));
    offset += 2;
    let mut end = offset + extension_total;
    if end > data.len() {
        // A complete hello whose extension block overclaims its length:
        // clamp and judge what is there.
        end = data.len();
    }
    let mut candidates = Candidates::new();
    let mut ech = false;
    while offset + 4 <= end {
        let kind = u16_at(data, offset);
        let len = usize::from(u16_at(data, offset + 2));
        offset += 4;
        if offset + len > end {
            break; // a malformed tail must not discard a name already read
        }
        match kind {
            ECH_EXTENSION_TYPE | ECH_LEGACY_EXTENSION_TYPE => ech = true,
            SNI_EXTENSION => {
                let found = parse_server_name_list(&data[offset..offset + len]);
                candidates.add_all(&found);
            }
            _ => {}
        }
        offset += len;
    }
    if ech {
        // GREASE ECH without a config still sends the extension, and
        // some stacks send the real name right beside it. Return the
        // outer names for block-only judging.
        return (candidates, SniState::Ech);
    }
    if !candidates.first.is_empty() {
        return (candidates, SniState::Found);
    }
    (Candidates::new(), SniState::None)
}

fn parse_server_name_list(data: &[u8]) -> Candidates {
    let mut candidates = Candidates::new();
    if data.len() < 2 {
        return candidates;
    }
    let list_len = usize::from(u16_at(data, 0));
    let mut data = &data[2..];
    if list_len < data.len() {
        data = &data[..list_len];
    }
    while data.len() >= 3 {
        let name_type = data[0];
        let name_len = usize::from(u16_at(data, 1));
        data = &data[3..];
        if name_len > data.len() {
            break;
        }
        if name_type == 0 {
            // Root trailing dots, a leading "*." and a ":port" suffix are
            // all normalized instead of making the candidate unusable.
            if let Some(name) = clean_sni_name(&data[..name_len]) {
                candidates.add(&name);
                if candidates.extra.len() >= 7 {
                    break;
                }
            }
        }
        data = &data[name_len..];
    }
    candidates
}

/// Convenience wrapper matching the old single-name API: the first
/// normalized SNI, or nothing unless the parser reached `Found`.
pub fn parse_tls_server_name(data: &[u8]) -> Option<String> {
    let (candidates, state) = parse_tls_server_names_state(data);
    if state == SniState::Found {
        Some(candidates.first)
    } else {
        None
    }
}

#[cfg(test)]
#[path = "tls/incomplete.rs"]
mod incomplete_tests;

#[cfg(test)]
#[path = "tls/candidates.rs"]
mod candidate_tests;
