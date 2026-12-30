use regex::Regex;

const ASCII_DIGIT: &str = "[0-9]";
const ASCII_WORD: &str = "[0-9A-Za-z_]";
const ASCII_SPACE: &str = "[\\t\\n\\f\\r ]";

#[derive(Clone, Copy, PartialEq, Eq)]
enum NegatedShorthand {
    Digit,
    Word,
    Space,
}

impl NegatedShorthand {
    fn positive(self) -> &'static str {
        match self {
            NegatedShorthand::Digit => "[0-9]",
            NegatedShorthand::Word => "[0-9A-Za-z_]",
            NegatedShorthand::Space => "[\\t\\n\\f\\r ]",
        }
    }

    fn negated(self) -> &'static str {
        match self {
            NegatedShorthand::Digit => "[^0-9]",
            NegatedShorthand::Word => "[^0-9A-Za-z_]",
            NegatedShorthand::Space => "[^\\t\\n\\f\\r ]",
        }
    }
}

pub fn translate(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let Some(next) = chars.next() else {
                    out.push('\\');
                    break;
                };
                match next {
                    'd' => out.push_str(ASCII_DIGIT),
                    'D' => out.push_str("[^0-9]"),
                    'w' => out.push_str(ASCII_WORD),
                    'W' => out.push_str("[^0-9A-Za-z_]"),
                    's' => out.push_str(ASCII_SPACE),
                    'S' => out.push_str("[^\\t\\n\\f\\r ]"),
                    'b' => out.push_str("(?-u:\\b)"),
                    'p' | 'P' => translate_unicode_escape(next, &mut chars, &mut out),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            }
            '[' => translate_class(&mut chars, &mut out),
            other => out.push(other),
        }
    }
    out
}

fn translate_unicode_escape(
    next: char,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    out: &mut String,
) {
    if chars.peek() == Some(&'{') {
        chars.next();
        if next == 'p' && chars.peek() == Some(&'^') {
            chars.next();
            out.push_str("\\P{");
        } else {
            out.push('\\');
            out.push(next);
            out.push('{');
        }
        return;
    }
    let Some(name) = chars.next() else {
        out.push('\\');
        out.push(next);
        return;
    };
    out.push('\\');
    out.push(next);
    out.push('{');
    out.push(name);
    out.push('}');
}

fn translate_class(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, out: &mut String) {
    let negated = if chars.peek() == Some(&'^') {
        chars.next();
        true
    } else {
        false
    };
    let mut positive = String::new();
    let mut negatives: Vec<NegatedShorthand> = Vec::new();
    if chars.peek() == Some(&']') {
        chars.next();
        positive.push(']');
    }
    let mut closed = false;
    while let Some(c) = chars.next() {
        match c {
            ']' => {
                closed = true;
                break;
            }
            '\\' => {
                let Some(next) = chars.next() else {
                    positive.push('\\');
                    break;
                };
                match next {
                    'd' => positive.push_str("0-9"),
                    'D' => push_negative(&mut negatives, NegatedShorthand::Digit),
                    'w' => positive.push_str("0-9A-Za-z_"),
                    'W' => push_negative(&mut negatives, NegatedShorthand::Word),
                    's' => positive.push_str("\\t\\n\\f\\r "),
                    'S' => push_negative(&mut negatives, NegatedShorthand::Space),
                    'b' => positive.push_str("\\x08"),
                    'p' | 'P' => translate_unicode_escape(next, chars, &mut positive),
                    other => {
                        positive.push('\\');
                        positive.push(other);
                    }
                }
            }
            '[' if chars.peek() == Some(&':') => {
                positive.push_str("[:");
                chars.next();
                while let Some(inner) = chars.next() {
                    positive.push(inner);
                    if inner == ':' && chars.peek() == Some(&']') {
                        positive.push(']');
                        chars.next();
                        break;
                    }
                }
            }
            other => positive.push(other),
        }
    }
    if negatives.is_empty() {
        out.push('[');
        if negated {
            out.push('^');
        }
        out.push_str(&positive);
        if closed {
            out.push(']');
        }
        return;
    }
    let mut terms: Vec<String> = Vec::new();
    if !positive.is_empty() {
        if negated {
            terms.push(format!("[^{positive}]"));
        } else {
            terms.push(format!("[{positive}]"));
        }
    }
    for negative in negatives {
        if negated {
            terms.push(negative.positive().to_string());
        } else {
            terms.push(negative.negated().to_string());
        }
    }
    match terms.len() {
        1 => out.push_str(&terms[0]),
        _ if negated => {
            let mut iter = terms.into_iter();
            let mut expr = iter.next().unwrap_or_default();
            for term in iter {
                expr = format!("[{expr}&&{term}]");
            }
            out.push_str(&expr);
        }
        _ => {
            out.push_str("(?:");
            out.push_str(&terms.join("|"));
            out.push(')');
        }
    }
}

fn push_negative(negatives: &mut Vec<NegatedShorthand>, shorthand: NegatedShorthand) {
    if !negatives.contains(&shorthand) {
        negatives.push(shorthand);
    }
}

fn top_level_alternation(pattern: &str) -> bool {
    let mut depth = 0i32;
    let mut in_class = false;
    let mut escaped = false;
    for c in pattern.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '[' if !in_class => in_class = true,
            ']' if in_class => in_class = false,
            '(' if !in_class => depth += 1,
            ')' if !in_class => depth -= 1,
            '|' if !in_class && depth == 0 => return true,
            _ => {}
        }
    }
    false
}

pub fn anchored_prefix(pattern: &str) -> String {
    if top_level_alternation(pattern) {
        return String::new();
    }
    let mut rest = pattern;
    while let Some(stripped) = rest.strip_prefix("(?") {
        let Some(close) = stripped.find(')') else {
            return String::new();
        };
        let flags = &stripped[..close];
        if flags.is_empty() || !flags.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-') {
            return String::new();
        }
        rest = &stripped[close + 1..];
    }
    let Some(rest) = rest.strip_prefix('^') else {
        return String::new();
    };
    let mut prefix = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let Some(next) = chars.next() else { break };
                if next.is_ascii_alphanumeric() {
                    return crate::text::go_lower(&prefix).into_owned();
                }
                prefix.push(next);
            }
            '*' | '+' | '?' | '{' => {
                prefix.pop();
                return crate::text::go_lower(&prefix).into_owned();
            }
            '.' | '(' | ')' | '[' | ']' | '}' | '|' | '^' | '$' => {
                return crate::text::go_lower(&prefix).into_owned();
            }
            c if !c.is_ascii() => return crate::text::go_lower(&prefix).into_owned(),
            c => prefix.push(c),
        }
    }
    crate::text::go_lower(&prefix).into_owned()
}

pub fn may_match_prefix(domain: &str, prefix: &str) -> bool {
    if prefix.is_empty() || !domain.is_ascii() {
        return true;
    }
    domain.len() >= prefix.len()
        && domain.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

pub fn compile_rule_regex(pattern: &str) -> Result<Regex, String> {
    let prefixed = if crate::text::has_fold_prefix(pattern) {
        pattern.to_string()
    } else {
        format!("(?i){pattern}")
    };
    Regex::new(&translate(&prefixed)).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, domain: &str) -> bool {
        compile_rule_regex(pattern)
            .unwrap_or_else(|error| panic!("{pattern}: {error}"))
            .is_match(domain)
    }

    #[test]
    fn plain_patterns_are_unchanged() {
        assert_eq!(translate("^ads\\.example\\.com$"), "^ads\\.example\\.com$");
        assert!(matches("^ad[s0-9]*\\.test\\.com$", "ad123.test.com"));
        assert!(!matches("^ad[s0-9]*\\.test\\.com$", "not-ads.test.com"));
    }

    #[test]
    fn shorthands_become_ascii() {
        assert_eq!(translate("\\d+"), "[0-9]+");
        assert_eq!(translate("[\\d]+"), "[0-9]+");
        assert_eq!(translate("\\s"), "[\\t\\n\\f\\r ]");
        assert_eq!(translate("[\\s]"), "[\\t\\n\\f\\r ]");
        assert_eq!(translate("\\w"), "[0-9A-Za-z_]");
        assert_eq!(translate("\\bads\\b"), "(?-u:\\b)ads(?-u:\\b)");
        assert_eq!(translate("[\\b]"), "[\\x08]");
    }

    #[test]
    fn ascii_shorthands_really_are_ascii() {
        assert!(!matches("^\\d+$", "\u{0661}"));
        assert!(matches("^s+$", "\u{017F}"));
    }

    #[test]
    fn negated_shorthands_inside_classes_stay_ascii() {
        assert_eq!(translate("[\\D]"), "[^0-9]");
        assert_eq!(translate("[\\W]"), "[^0-9A-Za-z_]");
        assert_eq!(translate("[\\S]"), "[^\\t\\n\\f\\r ]");
        assert_eq!(translate("[^\\D]"), "[0-9]");
        assert_eq!(translate("[a\\D]"), "(?:[a]|[^0-9])");
        assert_eq!(translate("[^5\\D]"), "[[^5]&&[0-9]]");
        assert!(matches("^[\\D]$", "a"));
        assert!(!matches("^[\\D]$", "5"));
        assert!(matches("^[\\D]$", "\u{0661}"));
        assert!(matches("^[\\W]$", "\u{0661}"));
        assert!(matches("^[\\S]$", "\u{00A0}"));
        assert!(matches("^[^\\D]$", "5"));
        assert!(!matches("^[^\\D]$", "a"));
        assert!(!matches("^[^\\D]$", "\u{0661}"));
        assert!(matches("^[a\\D]+$", "ab"));
        assert!(!matches("^[a\\D]+$", "a5"));
        assert!(matches("^[^5\\D]+$", "6"));
        assert!(!matches("^[^5\\D]+$", "5"));
        assert!(!matches("^[^5\\D]+$", "a"));
        assert!(matches("^[^\\D\\W]+$", "123"));
        assert!(!matches("^[^\\D\\W]+$", "a"));
        assert!(matches("^[\\D\\W]+$", "a"));
        assert!(!matches("^[^\\D\\S]$", "a"));
        assert!(!matches("^[^\\D\\S]$", "5"));
        assert!(matches("^[[:alpha:]\\D]+$", "ab"));
    }

    #[test]
    fn unicode_classes_and_brace_forms() {
        assert_eq!(translate("\\pL"), "\\p{L}");
        assert_eq!(translate("\\P{Greek}"), "\\P{Greek}");
        assert_eq!(translate("\\p{^Greek}"), "\\P{Greek}");
        assert!(!translate("\\p{^Greek}").contains("p{^"));
    }

    #[test]
    fn classes_with_brackets_and_carets_survive() {
        assert_eq!(translate("[]a]"), "[]a]");
        assert_eq!(translate("[^]a]"), "[^]a]");
        assert!(matches("^[]a]+$", "]a"));
        assert!(matches("^[^]a]+$", "bcd"));
    }

    #[test]
    fn anchored_prefix_matches_the_go_reference_cases() {
        let cases = [
            (r"(?i)^banner7\..*\.cn$", "banner7."),
            (r"(?i)^ad[0-9]+\.", "ad"),
            (r"(?i)ads\.", ""),
            (r"(?i)^(ads|track)\.", ""),
            (r"(?i)^a|^b", ""),
            (r"(?i)^ab?c", "a"),
        ];
        for (pattern, want) in cases {
            assert_eq!(anchored_prefix(pattern), want, "{pattern}");
        }
    }

    #[test]
    fn anchored_prefix_never_rejects_a_real_match() {
        let patterns = [
            r"(?i)^banner7\..*\.cn$",
            r"(?i)^ad[0-9]+\.",
            r"^ads\.example\.com$",
            r"(?is)^a.b",
            r"^a{2}b",
            r"^x\\y",
        ];
        let domains = [
            "banner7.x.cn",
            "banner7x.cn",
            "ad12.com",
            "ads.example.com",
            "a\nb",
            "aab",
            "x\\y",
            "zzz.example",
            "ads.example.com.",
        ];
        for pattern in patterns {
            let regex =
                compile_rule_regex(pattern).unwrap_or_else(|error| panic!("{pattern}: {error}"));
            let prefix = anchored_prefix(&format!("(?i){pattern}"));
            for domain in domains {
                if regex.is_match(domain) && !may_match_prefix(domain, &prefix) {
                    panic!("prefix {prefix:?} rejected {domain:?} for {pattern:?}");
                }
            }
        }
    }

    #[test]
    fn inline_flags_are_kept() {
        assert!(matches("(?i)^ADS\\.com$", "ads.com"));
        assert!(matches("(?s)^a.b$", "a\nb"));
    }
}
