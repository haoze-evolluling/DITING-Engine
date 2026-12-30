pub use diting_go_compat::ip::is_unspecified;
use diting_go_compat::ip::to4;

pub fn is_link_local_unicast(bytes: &[u8]) -> bool {
    match to4(bytes) {
        Some(v4) => v4[0] == 169 && v4[1] == 254,
        None => bytes.len() == 16 && bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80,
    }
}

pub fn is_private_ip(bytes: &[u8]) -> bool {
    let Some(v4) = to4(bytes) else {
        return bytes.len() == 16 && (bytes[0] & 0xfe) == 0xfc;
    };
    match v4[0] {
        10 => true,
        172 => (16..=31).contains(&v4[1]),
        192 => v4[1] == 168,
        _ => false,
    }
}

pub fn is_loopback_or_internal(bytes: &[u8]) -> bool {
    match bytes.len() {
        4 => is_non_public_v4([bytes[0], bytes[1], bytes[2], bytes[3]]),
        16 => match to4(bytes) {
            Some(v4) => is_non_public_v4(v4),
            None => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                is_non_public_v6(&octets)
            }
        },
        _ => false,
    }
}

fn is_non_public_v4(v4: [u8; 4]) -> bool {
    let [a, b, c, _] = v4;
    let address = std::net::Ipv4Addr::from(v4);
    address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 240
}

fn is_non_public_v6(bytes: &[u8; 16]) -> bool {
    let mut segments = [0u16; 8];
    for (index, segment) in segments.iter_mut().enumerate() {
        *segment = u16::from_be_bytes([bytes[index * 2], bytes[index * 2 + 1]]);
    }
    let [s0, s1, s2, s3, s4, s5, s6, s7] = segments;
    if (s0 & 0xfe00) == 0xfc00
        || (s0 & 0xffc0) == 0xfe80
        || (s0 & 0xffc0) == 0xfec0
        || (s0 & 0xff00) == 0xff00
    {
        return true;
    }
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return true;
    }
    if s0 == 0x0064 && s1 == 0xff9b {
        if s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
            return is_non_public_v4(ipv4_from_segments(s6, s7));
        }
        if s2 == 0x0001 {
            return true;
        }
    }
    if s0 == 0x2002 {
        return is_non_public_v4(ipv4_from_segments(s1, s2));
    }
    if s0 == 0x2001 && s1 == 0 {
        let server = ipv4_from_segments(s2, s3);
        let client = ipv4_from_segments(!s6, !s7);
        return is_non_public_v4(server) || is_non_public_v4(client);
    }
    false
}

fn ipv4_from_segments(high: u16, low: u16) -> [u8; 4] {
    [
        (high >> 8) as u8,
        (high & 0xff) as u8,
        (low >> 8) as u8,
        (low & 0xff) as u8,
    ]
}

pub fn is_tls_client_port(port: u16) -> bool {
    matches!(port, 443 | 465 | 993 | 8443)
}

#[cfg(test)]
mod tests;
