use std::collections::HashMap;

use diting_cosmetic_core::host::normalize_host;
use http::uri::PathAndQuery;
use http::Uri;
use regex::Regex;

#[derive(Debug, Clone)]
pub struct RemoveParamRule {
    pub pattern: String,
    pub param: String,
}

#[derive(Debug, Default)]
pub struct RemoveParamStore {
    wildcard: Vec<CompiledRule>,
    by_host: HashMap<String, Vec<CompiledRule>>,
}

#[derive(Debug)]
struct CompiledRule {
    path_prefix: Option<String>,
    matcher: ParamMatcher,
}

#[derive(Debug)]
enum ParamMatcher {
    All,
    Exact(String),
    Glob(String),
    Regex(Regex),
}

#[derive(serde::Deserialize)]
struct RawRule {
    #[serde(default)]
    pattern: String,
    #[serde(default)]
    param: String,
}

impl RemoveParamStore {
    pub fn from_json(payload: &str) -> Result<RemoveParamStore, String> {
        if payload.trim().is_empty() {
            return Ok(RemoveParamStore::default());
        }
        let raw: Vec<RawRule> = serde_json::from_str(payload)
            .map_err(|error| format!("SetRemoveParamRules: invalid JSON: {error}"))?;
        let mut wildcard = Vec::new();
        let mut by_host: HashMap<String, Vec<CompiledRule>> = HashMap::new();
        for rule in raw {
            let pattern = normalize_pattern(&rule.pattern);
            if pattern.is_empty() || pattern.starts_with('~') {
                continue;
            }
            let param = rule.param.trim().to_string();
            let matcher = if param.is_empty() {
                ParamMatcher::All
            } else if param.len() >= 2 && param.starts_with('/') && param.ends_with('/') {
                match diting_go_compat::regex::compile_rule_regex(&param[1..param.len() - 1]) {
                    Ok(regex) => ParamMatcher::Regex(regex),
                    Err(_) => continue,
                }
            } else if param.contains('*') {
                ParamMatcher::Glob(param)
            } else {
                ParamMatcher::Exact(param)
            };
            if pattern == "*" {
                wildcard.push(CompiledRule {
                    path_prefix: None,
                    matcher,
                });
                continue;
            }
            let (pattern_host, path_prefix) = match pattern.split_once('/') {
                Some((host, rest)) => (host, Some(format!("/{rest}"))),
                None => (pattern.as_str(), None),
            };
            by_host
                .entry(pattern_host.to_string())
                .or_default()
                .push(CompiledRule {
                    path_prefix,
                    matcher,
                });
        }
        Ok(RemoveParamStore { wildcard, by_host })
    }

    pub fn is_empty(&self) -> bool {
        self.wildcard.is_empty() && self.by_host.is_empty()
    }

    pub fn rewrite(&self, uri: &Uri, host: &str) -> Option<Uri> {
        let query = uri.query()?;
        if query.is_empty() || self.is_empty() {
            return None;
        }
        let host = normalize_host(host);
        let path = uri.path();
        if self.wildcard.is_empty() && !self.any_suffix_rules(&host, |rules| !rules.is_empty()) {
            return None;
        }
        let mut kept: Vec<&str> = Vec::new();
        let mut removed = false;
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let raw_key = pair.split_once('=').map_or(pair, |(key, _)| key);
            let decoded = decode_query_key(raw_key);
            let key = decoded.as_deref().unwrap_or(raw_key);
            if self.matches_key(&host, path, key) {
                removed = true;
                continue;
            }
            kept.push(pair);
        }
        if !removed {
            return None;
        }
        let mut rebuilt = uri.clone().into_parts();
        let path_and_query = if kept.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{}", kept.join("&"))
        };
        rebuilt.path_and_query = Some(PathAndQuery::from_maybe_shared(path_and_query).ok()?);
        Uri::from_parts(rebuilt).ok()
    }

    fn matches_key(&self, host: &str, path: &str, key: &str) -> bool {
        if self.wildcard.iter().any(|rule| rule.matcher.matches(key)) {
            return true;
        }
        self.any_suffix_rules(host, |rules| {
            rules.iter().any(|rule| {
                rule.path_prefix
                    .as_deref()
                    .is_none_or(|prefix| path.starts_with(prefix))
                    && rule.matcher.matches(key)
            })
        })
    }

    fn any_suffix_rules(&self, host: &str, mut check: impl FnMut(&[CompiledRule]) -> bool) -> bool {
        if host.is_empty() {
            return false;
        }
        let mut remaining = host;
        loop {
            if let Some(rules) = self.by_host.get(remaining) {
                if check(rules) {
                    return true;
                }
            }
            match remaining.find('.') {
                None => return false,
                Some(index) if index == remaining.len() - 1 => return false,
                Some(index) => remaining = &remaining[index + 1..],
            }
        }
    }
}

impl ParamMatcher {
    fn matches(&self, key: &str) -> bool {
        match self {
            ParamMatcher::All => true,
            ParamMatcher::Exact(name) => key == name,
            ParamMatcher::Glob(pattern) => glob_matches(pattern, key),
            ParamMatcher::Regex(regex) => regex.is_match(key),
        }
    }
}

fn normalize_pattern(raw: &str) -> String {
    let lowered =
        diting_go_compat::text::go_lower(diting_go_compat::text::go_trim_space(raw)).into_owned();
    match lowered.split_once('/') {
        Some((host, rest)) => format!("{}/{rest}", normalize_host(host)),
        None => normalize_host(&lowered),
    }
}

fn decode_query_key(key: &str) -> Option<String> {
    if !key.contains('%') && !key.contains('+') {
        return None;
    }
    let bytes = key.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => match (hex(bytes[index + 1]), hex(bytes[index + 2]))
            {
                (Some(high), Some(low)) => {
                    out.push(high * 16 + low);
                    index += 3;
                }
                _ => {
                    out.push(b'%');
                    index += 1;
                }
            },
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    let segments: Vec<&str> = pattern.split('*').collect();
    if segments.len() == 1 {
        return value == pattern;
    }
    let first = segments[0];
    let Some(mut rest) = value.strip_prefix(first) else {
        return false;
    };
    let last = segments[segments.len() - 1];
    if !last.is_empty() {
        let Some(prefix) = rest.strip_suffix(last) else {
            return false;
        };
        rest = prefix;
    }
    for segment in &segments[1..segments.len() - 1] {
        if segment.is_empty() {
            continue;
        }
        let Some(index) = rest.find(segment) else {
            return false;
        };
        rest = &rest[index + segment.len()..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> RemoveParamStore {
        RemoveParamStore::from_json(
            r#"[
                {"pattern":"example.com","param":"utm_source"},
                {"pattern":"*","param":"/^fbclid$/"}
            ]"#,
        )
        .expect("valid payload")
    }

    #[test]
    fn removes_exact_and_regex_parameters() {
        let uri: Uri = "https://a.example.com/p?utm_source=x&keep=1&fbclid=y"
            .parse()
            .expect("uri");
        let rewritten = store().rewrite(&uri, "a.example.com").expect("rewritten");
        assert_eq!(rewritten.to_string(), "https://a.example.com/p?keep=1");
    }

    #[test]
    fn leaves_other_hosts_and_clean_urls_alone() {
        let uri: Uri = "https://other.test/p?utm_source=x".parse().expect("uri");
        assert!(store().rewrite(&uri, "other.test").is_none());
        let clean: Uri = "https://a.example.com/p?keep=1".parse().expect("uri");
        assert!(store().rewrite(&clean, "a.example.com").is_none());
    }

    #[test]
    fn path_patterns_are_anchored_at_the_start() {
        let store = RemoveParamStore::from_json(r#"[{"pattern":"example.com/ads","param":"x"}]"#)
            .expect("valid payload");
        let yes: Uri = "https://example.com/ads/p?x=1".parse().expect("uri");
        assert!(store.rewrite(&yes, "example.com").is_some());
        let no: Uri = "https://example.com/other?x=1".parse().expect("uri");
        assert!(store.rewrite(&no, "example.com").is_none());
    }

    #[test]
    fn path_patterns_require_a_host_label_boundary() {
        let store = RemoveParamStore::from_json(r#"[{"pattern":"ample.com/ads","param":"x"}]"#)
            .expect("valid payload");
        let spoof: Uri = "https://example.com/ads?x=1".parse().expect("uri");
        assert!(store.rewrite(&spoof, "example.com").is_none());

        let store = RemoveParamStore::from_json(r#"[{"pattern":"example.com/ads","param":"x"}]"#)
            .expect("valid payload");
        let exact: Uri = "https://example.com/ads/p?x=1".parse().expect("uri");
        assert!(store.rewrite(&exact, "example.com").is_some());
        let subdomain: Uri = "https://cdn.example.com/ads?x=1".parse().expect("uri");
        assert!(store.rewrite(&subdomain, "cdn.example.com").is_some());
        let other: Uri = "https://example.com/other?x=1".parse().expect("uri");
        assert!(store.rewrite(&other, "example.com").is_none());
    }

    #[test]
    fn glob_parameters_are_anchored_at_both_ends() {
        let store = RemoveParamStore::from_json(r#"[{"pattern":"example.com","param":"a*b"}]"#)
            .expect("valid payload");
        let yes: Uri = "https://example.com/p?aXXb=1&keep=2".parse().expect("uri");
        assert_eq!(
            store.rewrite(&yes, "example.com").unwrap().to_string(),
            "https://example.com/p?keep=2"
        );
        let no: Uri = "https://example.com/p?aXXbzzz=1&keep=2"
            .parse()
            .expect("uri");
        assert!(store.rewrite(&no, "example.com").is_none());
    }

    #[test]
    fn encoded_query_keys_are_decoded_before_matching() {
        let store =
            RemoveParamStore::from_json(r#"[{"pattern":"example.com","param":"utm_source"}]"#)
                .expect("valid payload");
        let uri: Uri = "https://example.com/p?utm%5Fsource=x&keep=1"
            .parse()
            .expect("uri");
        assert_eq!(
            store.rewrite(&uri, "example.com").unwrap().to_string(),
            "https://example.com/p?keep=1"
        );
        let store =
            RemoveParamStore::from_json(r#"[{"pattern":"example.com","param":"utm source"}]"#)
                .expect("valid payload");
        let uri: Uri = "https://example.com/p?utm+source=x&keep=1"
            .parse()
            .expect("uri");
        assert_eq!(
            store.rewrite(&uri, "example.com").unwrap().to_string(),
            "https://example.com/p?keep=1"
        );
    }

    #[test]
    fn configured_patterns_are_normalized() {
        let store = RemoveParamStore::from_json(
            r#"[{"pattern":"Example.COM.","param":"utm_source"},
                {"pattern":"Example.COM./ads","param":"fbclid"}]"#,
        )
        .expect("valid payload");
        let host: Uri = "https://example.com/p?utm_source=x&keep=1"
            .parse()
            .expect("uri");
        assert_eq!(
            store.rewrite(&host, "example.com").unwrap().to_string(),
            "https://example.com/p?keep=1"
        );
        let dotted: Uri = "https://example.com./p?utm_source=x&keep=1"
            .parse()
            .expect("uri");
        assert_eq!(
            store.rewrite(&dotted, "example.com.").unwrap().to_string(),
            "https://example.com./p?keep=1"
        );
        let path: Uri = "https://sub.example.com/ads?fbclid=y&keep=1"
            .parse()
            .expect("uri");
        assert_eq!(
            store.rewrite(&path, "sub.example.com").unwrap().to_string(),
            "https://sub.example.com/ads?keep=1"
        );
    }
}
