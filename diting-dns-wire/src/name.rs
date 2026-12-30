use diting_name_core::{dns_label_class, to_punycode_name, valid_parsed_name};

pub const MAX_NAME_WIRE_OCTETS: i32 = 255;
const MAX_COMPRESSION_POINTERS: usize = 126;
const MAX_READ_LABELS: usize = 127;
const MAX_READ_POINTERS: usize = 8;
const MAX_READ_JOINED: usize = 768;

/// Reads one (possibly compressed) DNS name as a matchable hostname:
/// lowercase, no trailing dot, IDN labels as punycode. Unlike
/// [`unpack_name`], which renders RFC 1035 escapes for display, this
/// rejects names a rule list could never match: dot, `*`, spaces and
/// other non-hostname ASCII inside a label. A root name (a single zero
/// byte) yields `""` so callers can tell SVCB `TargetName="."` apart
/// from a malformed name. `None` on any structural problem, including
/// a pointer or label past `limit`; callers fail open.
pub fn read_name(wire: &[u8], start: usize, limit: usize) -> Option<(String, usize)> {
    let limit = limit.min(wire.len());
    let mut joined: Vec<u8> = Vec::new();
    let mut next: Option<usize> = None;
    let mut offset = start;
    let mut jumps = 0usize;
    let mut labels = 0usize;

    loop {
        if offset >= limit {
            return None;
        }
        let length = wire[offset] as usize;
        offset += 1;
        if length == 0 {
            break;
        }
        if length >= 0xc0 {
            if offset >= limit || jumps >= MAX_READ_POINTERS {
                return None;
            }
            let pointer = ((length & 0x3f) << 8) | wire[offset] as usize;
            offset += 1;
            if next.is_none() {
                next = Some(offset);
            }
            if pointer >= limit {
                return None;
            }
            offset = pointer;
            jumps += 1;
            continue;
        }
        if length > 63 || offset + length > limit {
            return None; // truncation / reserved label types
        }
        labels += 1;
        if labels > MAX_READ_LABELS {
            return None; // a legal 253-char name needs at most 127 labels
        }
        if !joined.is_empty() {
            joined.push(b'.');
        }
        for &byte in &wire[offset..offset + length] {
            if byte < 0x80 && dns_label_class(byte) > 1 {
                return None; // dot/star/other ASCII: not a hostname
            }
            joined.push(byte);
        }
        if joined.len() > MAX_READ_JOINED {
            return None;
        }
        offset += length;
    }

    let next = next.unwrap_or(offset);
    if joined.is_empty() {
        return Some((String::new(), next)); // root "."
    }
    let name = if joined.is_ascii() {
        if joined.len() > 253 {
            return None;
        }
        let name = String::from_utf8(joined).ok()?.to_ascii_lowercase();
        if !valid_parsed_name(&name) {
            return None;
        }
        name
    } else {
        to_punycode_name(&joined)?
    };
    Some((name, next))
}

pub fn unpack_name(wire: &[u8], start: usize, limit: usize) -> Option<(String, usize)> {
    unpack_name_with(wire, start, limit, true)
}

pub(crate) fn unpack_name_uncompressed(
    wire: &[u8],
    start: usize,
    limit: usize,
) -> Option<(String, usize)> {
    unpack_name_with(wire, start, limit, false)
}

fn unpack_name_with(
    wire: &[u8],
    start: usize,
    limit: usize,
    allow_pointers: bool,
) -> Option<(String, usize)> {
    let mut text = String::new();
    let consumed = walk_name_labels(wire, start, limit, allow_pointers, |label| {
        for &byte in label {
            push_escaped(&mut text, byte);
        }
        text.push('.');
    })?;
    if text.is_empty() {
        text.push('.');
    }
    Some((text, consumed))
}

pub fn skip_name(wire: &[u8], start: usize, limit: usize) -> Option<usize> {
    walk_name_labels(wire, start, limit, true, |_| {})
}

/// Skips a name by its wire structure only (labels and one pointer),
/// without validating label bytes. Used to resynchronise on the next
/// RR when an owner name is structurally complete but not a legal
/// hostname, so a bad name does not discard the records after it.
pub fn scan_name_wire(wire: &[u8], start: usize) -> Option<usize> {
    let mut offset = start;
    loop {
        if offset >= wire.len() {
            return None;
        }
        let length = wire[offset] as usize;
        offset += 1;
        if length == 0 {
            return Some(offset);
        }
        if length >= 0xc0 {
            if offset >= wire.len() {
                return None;
            }
            return Some(offset + 1);
        }
        if length > 63 || offset + length > wire.len() {
            return None;
        }
        offset += length;
    }
}

fn walk_name_labels(
    wire: &[u8],
    start: usize,
    limit: usize,
    allow_pointers: bool,
    mut on_label: impl FnMut(&[u8]),
) -> Option<usize> {
    let limit = limit.min(wire.len());
    let mut offset = start;
    let mut budget = MAX_NAME_WIRE_OCTETS;
    let mut pointers = 0usize;
    let mut consumed: Option<usize> = None;

    loop {
        if offset >= limit {
            return None;
        }
        let byte = wire[offset] as usize;
        offset += 1;
        match byte & 0xc0 {
            0x00 => {
                if byte == 0 {
                    if consumed.is_none() {
                        consumed = Some(offset);
                    }
                    break;
                }
                if offset + byte > limit {
                    return None;
                }
                budget -= (byte + 1) as i32;
                if budget <= 0 {
                    return None;
                }
                on_label(&wire[offset..offset + byte]);
                offset += byte;
            }
            0xc0 => {
                if !allow_pointers || offset >= limit {
                    return None;
                }
                let low = wire[offset] as usize;
                offset += 1;
                if consumed.is_none() {
                    consumed = Some(offset);
                }
                pointers += 1;
                if pointers > MAX_COMPRESSION_POINTERS {
                    return None;
                }
                offset = ((byte & 0x3f) << 8) | low;
            }
            _ => return None,
        }
    }

    consumed
}

fn push_escaped(text: &mut String, byte: u8) {
    if matches!(
        byte,
        b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\'
    ) {
        text.push('\\');
        text.push(byte as char);
    } else if !(b' '..=b'~').contains(&byte) {
        text.push('\\');
        text.push((b'0' + byte / 100) as char);
        text.push((b'0' + (byte / 10) % 10) as char);
        text.push((b'0' + byte % 10) as char);
    } else {
        text.push(byte as char);
    }
}

pub fn pack_name(name: &str, out: &mut Vec<u8>) -> bool {
    let start = out.len();
    if name == "." {
        out.push(0);
        return true;
    }

    let bytes = name.as_bytes();
    let mut label: Vec<u8> = Vec::with_capacity(64);
    let mut index = 0usize;
    let mut closed = false;

    let flush = |label: &mut Vec<u8>, out: &mut Vec<u8>, closed: &mut bool| -> bool {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label);
        label.clear();
        *closed = true;
        true
    };

    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' {
            index += 1;
            if index >= bytes.len() {
                out.truncate(start);
                return false;
            }
            let escaped = bytes[index];
            if escaped.is_ascii_digit() {
                if index + 2 >= bytes.len() {
                    out.truncate(start);
                    return false;
                }
                let digits = &bytes[index..index + 3];
                if !digits.iter().all(|digit| digit.is_ascii_digit()) {
                    out.truncate(start);
                    return false;
                }
                let value = (digits[0] - b'0') as u32 * 100
                    + (digits[1] - b'0') as u32 * 10
                    + (digits[2] - b'0') as u32;
                if value > 255 {
                    out.truncate(start);
                    return false;
                }
                label.push(value as u8);
                index += 3;
            } else {
                label.push(escaped);
                index += 1;
            }
            continue;
        }

        if byte == b'.' {
            if !flush(&mut label, out, &mut closed) {
                out.truncate(start);
                return false;
            }
            index += 1;
            continue;
        }

        label.push(byte);
        index += 1;
    }

    if !label.is_empty() {
        if !flush(&mut label, out, &mut closed) {
            out.truncate(start);
            return false;
        }
    } else if !closed {
        out.truncate(start);
        return false;
    }

    out.push(0);
    if out.len() - start > MAX_NAME_WIRE_OCTETS as usize {
        out.truncate(start);
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_name_matches_unpack_name_on_valid_and_invalid_inputs() {
        let mut wire = Vec::new();
        assert!(pack_name("www.example.com.", &mut wire));
        let second_start = wire.len();
        wire.extend_from_slice(&[3, b's', b'u', b'b', 0xc0, 0x04]);
        let root_start = wire.len();
        wire.push(0);

        for start in [0, second_start, root_start] {
            let expected = unpack_name(&wire, start, wire.len()).map(|(_, end)| end);
            assert_eq!(skip_name(&wire, start, wire.len()), expected);
        }

        let loop_wire = [0xc0, 0x00];
        assert_eq!(unpack_name(&loop_wire, 0, loop_wire.len()), None);
        assert_eq!(skip_name(&loop_wire, 0, loop_wire.len()), None);

        let truncated = [5, b'a', b'b'];
        assert_eq!(unpack_name(&truncated, 0, truncated.len()), None);
        assert_eq!(skip_name(&truncated, 0, truncated.len()), None);
    }

    #[test]
    fn read_name_normalizes_and_rejects_non_hostnames() {
        let mut wire = Vec::new();
        assert!(pack_name("WWW.Example.COM.", &mut wire));
        let (name, end) = read_name(&wire, 0, wire.len()).expect("hostname");
        assert_eq!(name, "www.example.com");
        assert_eq!(end, wire.len());

        let compressed = [0xc0, 0x00];
        assert_eq!(
            read_name(&compressed, 0, compressed.len()),
            None,
            "self pointer"
        );

        let root = [0u8];
        assert_eq!(
            read_name(&root, 0, root.len()),
            Some((String::new(), 1)),
            "a root name is distinct from a malformed one"
        );

        let mut star = Vec::new();
        assert!(pack_name("*.ads.example.", &mut star));
        assert_eq!(read_name(&star, 0, star.len()), None, "star inside a label");

        let mut escaped = Vec::new();
        assert!(pack_name("a\\.b.example.", &mut escaped));
        assert_eq!(
            read_name(&escaped, 0, escaped.len()),
            None,
            "escaped names are display forms, not hostnames"
        );

        let mut idn = Vec::new();
        assert!(pack_name("bücher.example.", &mut idn));
        assert_eq!(
            read_name(&idn, 0, idn.len())
                .map(|(name, _)| name)
                .as_deref(),
            Some("xn--bcher-kva.example")
        );
    }

    #[test]
    fn read_name_honours_the_limit_for_pointers() {
        let mut wire = Vec::new();
        assert!(pack_name("example.com.", &mut wire));
        let tail = wire.len();
        wire.extend_from_slice(&[3, b'w', b'w', b'w', 0xc0, 0x00]);
        assert!(read_name(&wire, tail, wire.len()).is_some());
        assert_eq!(
            read_name(&wire, tail, tail + 4),
            None,
            "the pointer target must stay inside the limit"
        );
    }
}
