const SNI_EXTENSION: u16 = 0x0000;
const ALPN_EXTENSION: u16 = 0x0010;
pub const MAX_CLIENT_HELLO_SIZE: usize = 64 * 1024;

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

/// Parse a TLS ClientHello spread across one or more TLS records.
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
    let mut p = 0usize;
    if !skip(ch, &mut p, 2 + 32)
        || !skip_u8_vec(ch, &mut p)
        || !skip_u16_vec(ch, &mut p)
        || !skip_u8_vec(ch, &mut p)
    {
        return ClientHelloParse::Invalid;
    }
    if ch.len().saturating_sub(p) < 2 {
        return ClientHelloParse::Invalid;
    }
    let ext_len = usize::from(u16_at(ch, p));
    p += 2;
    if ext_len != ch.len().saturating_sub(p) {
        return ClientHelloParse::Invalid;
    }
    let end = p + ext_len;
    let mut info = ClientHelloInfo {
        server_name: Vec::new(),
        alpn_protocols: Vec::new(),
    };
    while p < end {
        if end - p < 4 {
            return ClientHelloParse::Invalid;
        }
        let kind = u16_at(ch, p);
        let len = usize::from(u16_at(ch, p + 2));
        p += 4;
        if end - p < len {
            return ClientHelloParse::Invalid;
        }
        let ext = &ch[p..p + len];
        if kind == SNI_EXTENSION {
            if ext.len() < 2 || usize::from(u16_at(ext, 0)) != ext.len() - 2 {
                return ClientHelloParse::Invalid;
            }
            let mut q = 2;
            while q < ext.len() {
                if ext.len() - q < 3 {
                    return ClientHelloParse::Invalid;
                }
                let name_type = ext[q];
                let name_len = usize::from(u16_at(ext, q + 1));
                q += 3;
                if ext.len() - q < name_len {
                    return ClientHelloParse::Invalid;
                }
                if name_type == 0 && info.server_name.is_empty() {
                    info.server_name = ext[q..q + name_len].to_vec();
                }
                q += name_len;
            }
        } else if kind == ALPN_EXTENSION {
            if ext.len() < 2 || usize::from(u16_at(ext, 0)) != ext.len() - 2 || ext.len() == 2 {
                return ClientHelloParse::Invalid;
            }
            let mut q = 2;
            while q < ext.len() {
                let len = usize::from(ext[q]);
                q += 1;
                if len == 0 || ext.len() - q < len {
                    return ClientHelloParse::Invalid;
                }
                info.alpn_protocols.push(ext[q..q + len].to_vec());
                q += len;
            }
        }
        p += len;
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

/// Compatibility API used by existing callers and the C ABI.
pub fn parse_client_hello_sni(record: &[u8]) -> &[u8] {
    // Keep the historical borrowed API's tolerant single-record behavior.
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
    let mut p = 34usize;
    let session_len = usize::from(ch[p]);
    p += 1 + session_len;
    if p + 2 > ch.len() {
        return &[];
    }
    let cipher_len = usize::from(u16::from_be_bytes([ch[p], ch[p + 1]]));
    p += 2 + cipher_len;
    if p + 1 > ch.len() {
        return &[];
    }
    let compression_len = usize::from(ch[p]);
    p += 1 + compression_len;
    if p + 2 > ch.len() {
        return &[];
    }
    let extension_len = usize::from(u16::from_be_bytes([ch[p], ch[p + 1]]));
    p += 2;
    let ext_end = p.saturating_add(extension_len).min(ch.len());
    while ext_end.saturating_sub(p) >= 4 {
        let kind = u16::from_be_bytes([ch[p], ch[p + 1]]);
        let len = usize::from(u16::from_be_bytes([ch[p + 2], ch[p + 3]]));
        p += 4;
        if ext_end.saturating_sub(p) < len {
            return &[];
        }
        if kind == SNI_EXTENSION {
            let ext = &ch[p..p + len];
            if ext.len() < 5 {
                return &[];
            }
            let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
            if list_len + 2 > ext.len() || ext[2] != 0 {
                return &[];
            }
            let name_len = usize::from(u16::from_be_bytes([ext[3], ext[4]]));
            if name_len + 5 > ext.len() {
                return &[];
            }
            return &ext[5..5 + name_len];
        }
        p += len;
    }
    &[]
}

#[cfg(test)]
mod tests;
