//! RFC 3492 punycode, UTS46 non-transitional (`ß` encodes as itself).
//!
//! Ported from nora-adblock 1.7.0 (GPL-3.0)
//! `rust/packet/src/name.rs`: `punycode_encode_label`,
//! `to_punycode_name`. Modification: moved into its own crate so
//! the DNS parser reuses the exact same encoding.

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

/// Converts a non-ASCII name to punycode. IDNA dot variants and
/// fullwidth ASCII are mapped first; each label's ASCII run must be
/// `[a-z0-9-_]` while non-ASCII labels are encoded as `xn--…`. A
/// leading `*.` is kept and trailing dots are stripped. Whitespace
/// or control characters reject the whole name.
pub fn to_punycode_name(value: &[u8]) -> Option<String> {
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
            // ASCII characters mixed into a non-ASCII label must
            // still be legal label characters (space was rejected
            // above; this rejects '/', ':', '@' and friends).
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
    if !crate::valid_parsed_name(out.trim_start_matches("*.")) {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idn_labels_become_punycode() {
        assert_eq!(
            to_punycode_name("bücher.example".as_bytes()).as_deref(),
            Some("xn--bcher-kva.example")
        );
        assert_eq!(
            to_punycode_name("例え.テスト".as_bytes()).as_deref(),
            Some("xn--r8jz45g.xn--zckzah")
        );
        assert_eq!(
            to_punycode_name("full\u{ff11}.test".as_bytes()).as_deref(),
            Some("full1.test"),
            "fullwidth ASCII is folded before encoding"
        );
        assert_eq!(
            to_punycode_name("a\u{3002}b".as_bytes()).as_deref(),
            Some("a.b"),
            "IDNA dot variants behave like '.'"
        );
        assert_eq!(
            to_punycode_name("*.bücher.example".as_bytes()).as_deref(),
            Some("*.xn--bcher-kva.example")
        );
        assert_eq!(
            to_punycode_name(b"Plain.Example.").as_deref(),
            Some("plain.example"),
            "ASCII input is only lowercased and trimmed"
        );
        assert_eq!(to_punycode_name(b"not a host"), None);
        assert_eq!(to_punycode_name(b""), None);
    }
}
