//! Hostname candidates and normalisation shared by the TLS and HTTP
//! parsers. Ported from nora-adblock 1.7.0 (GPL-3.0)
//! `rust/packet/src/name.rs`; ALPN handling stays in `tls`.
//!
//! A ClientHello (or request) may carry several names: duplicate
//! `server_name` extensions and multiple `host_name` entries are
//! illegal TLS, but stacks disagree on first-versus-last, so callers
//! judge every candidate and block when any one is blocked. Names are
//! normalized to lowercase ASCII here; non-ASCII labels become
//! punycode so IDN forms still match the rule lists.

pub(crate) use diting_name_core::{
    clean_server_name as clean_sni_name, clean_validated_name as clean_validated,
};

/// Distinct hostname candidates extracted from one packet: the first
/// name plus additional distinct ones (at most 8 total). The cap stops
/// a hello stuffed with `server_name` entries from amplifying a list
/// scan.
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

    /// The first candidate, or an empty string when there is none.
    pub fn first(&self) -> &str {
        &self.first
    }

    /// All candidates, first one first. An empty `first` is skipped so
    /// `add_all` can fold a candidate set into an empty one.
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

/// Normalizes a Host/authority value: trims space, strips a leading
/// `*.`, userinfo, `:port` (not inside `[v6]`), brackets and trailing
/// dots, lowercases, then validates. Shared by the Host header and the
/// request-target candidates so both judge identically.
pub(crate) fn clean_http_host(value0: &[u8]) -> Option<String> {
    let mut value = trim_space(value0);
    if value.len() >= 2 && value[0] == b'*' && value[1] == b'.' {
        value = &value[2..];
    }
    // A userinfo-shaped Host ("x@ads.example.com") is invalid, but
    // stacks that split on '@' route by the part after it.
    if let Some(at) = value.iter().rposition(|&c| c == b'@') {
        value = &value[at + 1..];
    }
    if let Some(index) = value.iter().rposition(|&c| c == b':') {
        if index > 0 && !value.contains(&b']') {
            value = &value[..index];
        }
    }
    while value.first() == Some(&b'[') || value.first() == Some(&b']') {
        value = &value[1..];
    }
    while value.last() == Some(&b'[') || value.last() == Some(&b']') {
        value = &value[..value.len() - 1];
    }
    while value.last() == Some(&b'.') {
        value = &value[..value.len() - 1];
    }
    clean_validated(value)
}

/// Go `bytes.TrimSpace`: ASCII whitespace plus the UTF-8 encodings of
/// U+0085 (NEL) and U+00A0 (NBSP) at the edges.
pub(crate) fn trim_space(mut value: &[u8]) -> &[u8] {
    loop {
        match value.first() {
            Some(b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r') => value = &value[1..],
            Some(0xc2) if value.len() >= 2 && (value[1] == 0x85 || value[1] == 0xa0) => {
                value = &value[2..]
            }
            _ => break,
        }
    }
    loop {
        match value.last() {
            Some(b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r') => {
                value = &value[..value.len() - 1]
            }
            Some(0x85 | 0xa0) if value.len() >= 2 && value[value.len() - 2] == 0xc2 => {
                value = &value[..value.len() - 2]
            }
            _ => break,
        }
    }
    value
}

/// UTF-8 case folding compatible with Go `EqualFold` for the name
/// headers this parser compares: ASCII uppercase folds to lowercase
/// and U+017F (long s) folds to `s`, so `Hoſt` is still a Host header.
fn fold_char(c: char) -> char {
    match c {
        'A'..='Z' => c.to_ascii_lowercase(),
        '\u{017F}' => 's',
        other => other,
    }
}

/// Case-insensitive equality, `text` expected lowercase. Go
/// `equalFoldBytes`; the ASCII path avoids decoding for the common
/// case.
pub(crate) fn equal_fold_bytes(bytes: &[u8], text: &str) -> bool {
    if bytes.len() == text.len()
        && bytes
            .iter()
            .zip(text.bytes())
            .all(|(&left, right)| left.eq_ignore_ascii_case(&right))
    {
        return true;
    }
    let Ok(folded) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut left = folded.chars();
    let mut right = text.chars();
    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) if fold_char(a) == b => {}
            _ => return false,
        }
    }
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
