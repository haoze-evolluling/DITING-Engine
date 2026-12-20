//! Hostname validation and normalization shared by the DNS, TLS and
//! HTTP parsers.
//!
//! Ported from nora-adblock 1.7.0 (GPL-3.0)
//! `rust/packet/src/name.rs`: `valid_parsed_name`, `dns_label_class`,
//! `clean_validated`, `clean_sni_name`. Modifications: moved into its
//! own crate; `clean_sni_name` is exported as `clean_server_name`.

/// A validated, lowercased hostname: letters/digits/hyphen plus dot
/// and underscore separators, at most 253 chars, no empty labels.
/// Anything else could forge lines in stats files or dodge every
/// rule, so it is rejected instead of being matched.
pub fn valid_parsed_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    for &byte in name.as_bytes() {
        if byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || byte == b'.'
            || byte == b'-'
            || byte == b'_'
        {
            continue;
        }
        return false;
    }
    !name.starts_with('.') && !name.ends_with('.') && !name.contains("..")
}

/// Classifies one QNAME byte for the fast scan: 0 = already-normalized
/// `[a-z0-9-_]`, 1 = uppercase, 2 = dot inside a label, 3 = `*`, 4 =
/// invalid.
pub const fn dns_label_class(byte: u8) -> u8 {
    match byte {
        b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => 0,
        b'A'..=b'Z' => 1,
        b'.' => 2,
        b'*' => 3,
        _ => 4,
    }
}

/// Lowercases and validates an ASCII hostname; non-ASCII input goes
/// through UTS46 punycode. Trailing/leading dots and empty labels are
/// rejected.
pub fn clean_validated_name(value: &[u8]) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    if !value.is_ascii() {
        return crate::to_punycode_name(value);
    }
    if value.len() > 253 {
        return None;
    }
    let mut out = String::with_capacity(value.len());
    let mut previous_dot = true; // a leading dot is an empty label
    for &byte in value {
        let folded = byte.to_ascii_lowercase();
        if !(folded.is_ascii_lowercase()
            || folded.is_ascii_digit()
            || folded == b'.'
            || folded == b'-'
            || folded == b'_')
        {
            return None;
        }
        if folded == b'.' && previous_dot {
            return None;
        }
        previous_dot = folded == b'.';
        out.push(folded as char);
    }
    if previous_dot {
        return None;
    }
    Some(out)
}

/// Normalizes one TLS `server_name` entry (or a DNS `ech=` public
/// name): lowercases, strips a leading `*.`, a `:port` suffix and root
/// trailing dots, then validates.
pub fn clean_server_name(value: &[u8]) -> Option<String> {
    let mut value = value;
    if value.len() >= 2 && value[0] == b'*' && value[1] == b'.' {
        value = &value[2..];
    }
    // A ":port" suffix (digits only, not inside a bracketed literal).
    if let Some(index) = value.iter().rposition(|&c| c == b':') {
        if index > 0 && !value.contains(&b']') {
            let suffix = &value[index + 1..];
            if !suffix.is_empty() && suffix.iter().all(u8::is_ascii_digit) {
                value = &value[..index];
            }
        }
    }
    while value.last() == Some(&b'.') {
        value = &value[..value.len() - 1];
    }
    clean_validated_name(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_name_normalization_strips_decorations() {
        assert_eq!(
            clean_server_name(b"*.Ads.Example.COM.").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(
            clean_server_name(b"example.test:443").as_deref(),
            Some("example.test")
        );
        assert_eq!(
            clean_server_name(b"*.example.test:8443").as_deref(),
            Some("example.test")
        );
        assert_eq!(clean_server_name(b"a..b"), None);
        assert_eq!(clean_server_name(b".leading"), None);
        // Trailing dots are stripped; a single label is still a legal SNI.
        assert_eq!(
            clean_server_name(b"trailing..").as_deref(),
            Some("trailing")
        );
        assert_eq!(clean_server_name(b"bad host"), None);
        assert_eq!(clean_server_name(b""), None);
    }

    #[test]
    fn idn_server_names_become_punycode() {
        assert_eq!(
            clean_server_name("bücher.example".as_bytes()).as_deref(),
            Some("xn--bcher-kva.example")
        );
        assert_eq!(
            clean_server_name("例え.テスト".as_bytes()).as_deref(),
            Some("xn--r8jz45g.xn--zckzah")
        );
        assert_eq!(
            clean_server_name("full\u{ff11}.test".as_bytes()).as_deref(),
            Some("full1.test")
        );
        assert_eq!(clean_server_name(b"not a host"), None);
    }

    #[test]
    fn label_classes_mark_what_a_fast_scan_accepts() {
        assert_eq!(dns_label_class(b'a'), 0);
        assert_eq!(dns_label_class(b'A'), 1);
        assert_eq!(dns_label_class(b'.'), 2);
        assert_eq!(dns_label_class(b'*'), 3);
        assert_eq!(dns_label_class(b'/'), 4);
        assert_eq!(dns_label_class(0x80), 4);
    }
}
