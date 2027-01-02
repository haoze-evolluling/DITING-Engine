//! Hostname candidates and normalization glue shared by the TLS and
//! HTTP wrappers. The normalization itself lives in `diting-name-core`.

use crate::bridge;

/// Distinct hostname candidates extracted from one packet: the first
/// name plus additional distinct ones (at most 8 total).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Candidates {
    pub(crate) first: String,
    pub(crate) extra: Vec<String>,
}

impl Candidates {
    pub fn new() -> Candidates {
        Candidates::default()
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_empty()
    }

    pub fn first(&self) -> &str {
        &self.first
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.first.as_str())
            .filter(|name| !name.is_empty())
            .chain(self.extra.iter().map(String::as_str))
    }

    pub fn add(&mut self, name: &str) {
        if name.is_empty() || name == self.first {
            return;
        }
        if self.first.is_empty() {
            self.first = name.to_owned();
            return;
        }
        if self.extra.iter().any(|existing| existing == name) {
            return;
        }
        if self.extra.len() >= 7 {
            return;
        }
        self.extra.push(name.to_owned());
    }

    pub fn add_all(&mut self, other: &Candidates) {
        for name in other.iter() {
            self.add(name);
        }
    }
}

#[allow(dead_code)]
pub(crate) fn clean_http_host(value0: &[u8]) -> Option<String> {
    bridge::clean_http_host(value0)
}

#[allow(dead_code)]
pub(crate) fn trim_space(value: &[u8]) -> &[u8] {
    bridge::trim_space(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_host_normalization_strips_decorations() {
        assert_eq!(
            clean_http_host(b"  Ads.Example.COM:8080 ").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(
            clean_http_host(b"*.ads.example.com.").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(
            clean_http_host(b"x@ads.example.com").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(clean_http_host(b"::1"), None);
        assert_eq!(clean_http_host(b"[]"), None);
        assert_eq!(clean_http_host(b"a..b"), None);
        assert_eq!(clean_http_host(b""), None);
    }

    #[test]
    fn trim_space_matches_go() {
        assert_eq!(trim_space(b"  value \t\r\n"), b"value");
        assert_eq!(
            trim_space("\u{00a0}value\u{00a0}".as_bytes()),
            b"value",
            "NEL/NBSP edges are trimmed like Go"
        );
        assert_eq!(
            trim_space("\u{2028}value".as_bytes()),
            "\u{2028}value".as_bytes(),
            "only the edge set Go trims is removed"
        );
        assert_eq!(trim_space(&[0xff, b' ', 0xff]), &[0xff, b' ', 0xff]);
        assert_eq!(trim_space(&[b' ', 0xff, b' ']), &[0xff]);
    }

    #[test]
    fn candidates_dedupe_and_cap() {
        let mut cands = Candidates::new();
        cands.add("a.example");
        cands.add("a.example");
        assert_eq!(cands.first, "a.example");
        assert!(cands.extra.is_empty());
        for index in 0..10 {
            cands.add(&format!("h{index}.example"));
        }
        assert_eq!(cands.iter().count(), 8);
        assert_eq!(cands.extra.len(), 7);
    }
}
