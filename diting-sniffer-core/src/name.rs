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

/// A validated, lowercased hostname: letters/digits/hyphen plus dot and
/// underscore separators, at most 253 chars, no empty labels. Anything
/// else could forge lines in stats files or dodge every rule, so it is
/// rejected instead of being matched.
pub(crate) fn valid_parsed_name(name: &str) -> bool {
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
#[allow(dead_code)] // used by the DNS parser once it shares this helper
pub(crate) const fn dns_label_class(byte: u8) -> u8 {
    match byte {
        b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => 0,
        b'A'..=b'Z' => 1,
        b'.' => 2,
        b'*' => 3,
        _ => 4,
    }
}

/// RFC 3492 punycode encoding of one already-lowercased non-ASCII label
/// (without the `xn--` prefix). UTS46 non-transitional: `ß` encodes as
/// itself rather than `ss`.
fn punycode_encode_label(label: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;

    fn adapt(mut delta: u32, num_points: u32, first: bool) -> u32 {
        delta = if first { delta / DAMP } else { delta / 2 };
        delta += delta / num_points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
    }

    fn digit(value: u32) -> u8 {
        if value < 26 {
            b'a' + value as u8
        } else {
            b'0' + (value - 26) as u8
        }
    }

    let chars: Vec<char> = label.chars().collect();
    let mut out: Vec<u8> = chars
        .iter()
        .filter_map(|c| c.is_ascii().then_some(*c as u8))
        .collect();
    let basic = out.len();
    let mut handled = basic;
    if basic > 0 && handled < chars.len() {
        out.push(b'-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    while handled < chars.len() {
        let m = chars
            .iter()
            .map(|&c| c as u32)
            .filter(|&cp| cp >= n)
            .min()?;
        delta = delta.checked_add((m - n).checked_mul(handled as u32 + 1)?)?;
        n = m;
        for &c in &chars {
            let cp = c as u32;
            if cp < n {
                delta = delta.checked_add(1)?;
            } else if cp == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, handled as u32 + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
        if out.len() > 59 {
            return None; // xn-- + encoding must fit a 63-byte label
        }
    }
    String::from_utf8(out).ok()
}

/// Converts a non-ASCII name to punycode. IDNA dot variants and fullwidth
/// ASCII are mapped first; each label's ASCII run must be `[a-z0-9-_]`
/// while non-ASCII labels are encoded as `xn--…`. A leading `*.` is
/// kept and trailing dots are stripped. Whitespace or control
/// characters reject the whole name.
pub(crate) fn to_punycode_name(value: &[u8]) -> Option<String> {
    if value.is_empty() || value.len() > 768 {
        return None;
    }
    let text = std::str::from_utf8(value).ok()?;
    let mut mapped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\u{3002}' | '\u{ff0e}' | '\u{ff61}' => mapped.push('.'),
            '\u{ff01}'..='\u{ff5e}' => mapped.push(char::from_u32(c as u32 - 0xfee0)?),
            c if c.is_whitespace() || c.is_control() => return None,
            c => mapped.push(c),
        }
    }
    let (wildcard, body) = match mapped.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, mapped.as_str()),
    };
    let body = body.trim_end_matches('.');
    if body.is_empty() || body.starts_with('.') || body.contains("..") {
        return None;
    }
    let mut out = String::new();
    if wildcard {
        out.push_str("*.");
    }
    for (index, label) in body.split('.').enumerate() {
        if label.is_empty() {
            return None;
        }
        if index > 0 {
            out.push('.');
        }
        if label.is_ascii() {
            if label.len() > 63
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            {
                return None;
            }
            out.push_str(&label.to_ascii_lowercase());
        } else {
            // ASCII characters mixed into a non-ASCII label must still be
            // legal label characters (space was rejected above; this
            // rejects '/', ':', '@' and friends).
            if !label
                .chars()
                .all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return None;
            }
            let lower: String = label.chars().flat_map(char::to_lowercase).collect();
            let encoded = punycode_encode_label(&lower)?;
            if encoded.len() + 4 > 63 {
                return None;
            }
            out.push_str("xn--");
            out.push_str(&encoded);
        }
        if out.len() > 253 {
            return None;
        }
    }
    if !valid_parsed_name(out.trim_start_matches("*.")) {
        return None;
    }
    Some(out)
}

fn clean_validated(value: &[u8]) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    if !value.is_ascii() {
        return to_punycode_name(value);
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

/// Normalizes one TLS `server_name` entry: lowercases, strips a leading
/// `*.`, a `:port` suffix and root trailing dots, then validates.
pub(crate) fn clean_sni_name(value: &[u8]) -> Option<String> {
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
    clean_validated(value)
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
    fn sni_normalization_strips_decorations() {
        assert_eq!(
            clean_sni_name(b"*.Ads.Example.COM.").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(
            clean_sni_name(b"example.test:443").as_deref(),
            Some("example.test")
        );
        assert_eq!(
            clean_sni_name(b"*.example.test:8443").as_deref(),
            Some("example.test")
        );
        assert_eq!(clean_sni_name(b"a..b"), None);
        assert_eq!(clean_sni_name(b".leading"), None);
        // Trailing dots are stripped; a single label is still a legal SNI.
        assert_eq!(clean_sni_name(b"trailing..").as_deref(), Some("trailing"));
        assert_eq!(clean_sni_name(b"bad host"), None);
        assert_eq!(clean_sni_name(b""), None);
    }

    #[test]
    fn idn_labels_become_punycode() {
        assert_eq!(
            clean_sni_name("bücher.example".as_bytes()).as_deref(),
            Some("xn--bcher-kva.example")
        );
        assert_eq!(
            clean_sni_name("例え.テスト".as_bytes()).as_deref(),
            Some("xn--r8jz45g.xn--zckzah")
        );
        assert_eq!(
            clean_sni_name("full\u{ff11}.test".as_bytes()).as_deref(),
            Some("full1.test")
        );
        assert_eq!(clean_sni_name(b"not a host"), None);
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
