//! Hostname validation and normalization shared by the DNS, TLS and
//! HTTP parsers. The normalization and UTS46 punycode implementation
//! lives in `cpp/kernels/name/`; this module is the thin Rust wrapper.

pub fn valid_parsed_name(name: &str) -> bool {
    crate::ffi::valid_parsed_name(name)
}

/// Classifies one QNAME byte for the fast scan: 0 = already-normalized
/// `[a-z0-9-_]`, 1 = uppercase, 2 = dot inside a label, 3 = `*`, 4 =
/// invalid. Kept as a `const fn` to preserve the original public API.
pub const fn dns_label_class(byte: u8) -> u8 {
    match byte {
        b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => 0,
        b'A'..=b'Z' => 1,
        b'.' => 2,
        b'*' => 3,
        _ => 4,
    }
}

pub fn clean_validated_name(value: &[u8]) -> Option<String> {
    crate::ffi::clean_validated_name(value)
}

pub fn clean_server_name(value: &[u8]) -> Option<String> {
    crate::ffi::clean_server_name(value)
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
