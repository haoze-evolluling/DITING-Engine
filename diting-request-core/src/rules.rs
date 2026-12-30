use diting_go_compat::text::{go_lower, go_trim_space};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchScope {
    Url,
    HostPath,
    Path,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub allow: bool,
    pub pattern: String,
    pub scope: MatchScope,
}

impl Rule {
    pub fn match_len(&self) -> usize {
        self.pattern.len()
    }

    pub fn matches(&self, url: &str, host_path: &str, path: &str) -> bool {
        let haystack = match self.scope {
            MatchScope::Url => url,
            MatchScope::HostPath => host_path,
            MatchScope::Path => path,
        };
        pattern_matches(&self.pattern, haystack)
    }
}

pub fn normalize(kind: &str, pattern: &str) -> Option<Rule> {
    let allow = match kind {
        "block" => false,
        "allow" => true,
        _ => return None,
    };
    let lowered = go_lower(go_trim_space(pattern)).into_owned();
    if lowered.contains("://")
        && !lowered.starts_with("http://")
        && !lowered.starts_with("https://")
    {
        return None;
    }
    let (scope, pattern) = if lowered.starts_with("http://") || lowered.starts_with("https://") {
        (MatchScope::Url, normalize_url_pattern(&lowered))
    } else if lowered.starts_with('/') {
        (MatchScope::Path, lowered)
    } else {
        (MatchScope::HostPath, normalize_host_path_pattern(&lowered))
    };
    if pattern.is_empty() {
        return None;
    }
    Some(Rule {
        allow,
        pattern,
        scope,
    })
}

fn strip_trailing_dot(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

fn normalize_authority_pattern(authority: &str) -> String {
    if authority.starts_with('[') {
        return authority.to_string();
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
        {
            let stripped = strip_trailing_dot(host);
            if stripped.len() != host.len() {
                return format!("{stripped}:{port}");
            }
        }
        return authority.to_string();
    }
    strip_trailing_dot(authority).to_string()
}

fn normalize_url_pattern(pattern: &str) -> String {
    let Some((scheme, rest)) = pattern.split_once("://") else {
        return pattern.to_string();
    };
    let (authority, suffix) = match rest.find('/') {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    format!(
        "{scheme}://{}{suffix}",
        normalize_authority_pattern(authority)
    )
}

fn normalize_host_path_pattern(pattern: &str) -> String {
    match pattern.split_once('/') {
        Some((authority, rest)) => {
            format!("{}/{rest}", normalize_authority_pattern(authority))
        }
        None => normalize_authority_pattern(pattern),
    }
}

pub fn normalize_all(rules: &[(String, String)]) -> Vec<Rule> {
    rules
        .iter()
        .filter_map(|(kind, pattern)| normalize(kind, pattern))
        .collect()
}

pub(crate) fn pattern_matches(pattern: &str, haystack: &str) -> bool {
    if !pattern.contains('*') {
        return haystack.starts_with(pattern);
    }
    let mut rest = haystack;
    let mut segments = pattern.split('*');
    let Some(first) = segments.next() else {
        return true;
    };
    if !rest.starts_with(first) {
        return false;
    }
    rest = &rest[first.len()..];
    for segment in segments {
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

    #[test]
    fn normalizes_scheme_host_path_and_path_patterns() {
        let scheme = normalize("block", "https://ads.test/p").expect("scheme");
        assert_eq!(scheme.scope, MatchScope::Url);
        let host_path = normalize("block", "ads.test/p").expect("host path");
        assert_eq!(host_path.scope, MatchScope::HostPath);
        let path = normalize("allow", "/telemetry").expect("path");
        assert_eq!(path.scope, MatchScope::Path);
        assert!(path.allow);
    }

    #[test]
    fn rejects_unknown_kinds_and_empty_patterns() {
        assert!(normalize("deny", "ads.test").is_none());
        assert!(normalize("block", "  ").is_none());
    }

    #[test]
    fn wildcard_segments_must_appear_in_order() {
        assert!(pattern_matches("ads.test/a*b.js", "ads.test/a/x/b.js?q=1"));
        assert!(!pattern_matches("ads.test/a*b.js", "ads.test/b.js/a"));
        assert!(pattern_matches("ads.test/*", "ads.test/anything"));
        assert!(pattern_matches("ads.test/", "ads.test/anything"));
    }

    #[test]
    fn leading_wildcards_are_preserved_and_match() {
        let wildcard = normalize("block", "*.ads.test/a*b.js").expect("wildcard");
        assert_eq!(wildcard.scope, MatchScope::HostPath);
        assert_eq!(wildcard.pattern, "*.ads.test/a*b.js");
        assert!(wildcard.matches("https://x.ads.test/a/b.js", "x.ads.test/a/b.js", "/a/b.js"));
        assert!(!wildcard.matches("https://ads.test/a/b.js", "ads.test/a/b.js", "/a/b.js"));

        let keyword = normalize("block", "*pixel*").expect("keyword");
        assert_eq!(keyword.pattern, "*pixel*");
        assert!(keyword.matches(
            "https://ads.test/pixel.gif",
            "ads.test/pixel.gif",
            "/pixel.gif"
        ));

        let leading = normalize("block", "*domain.test/path").expect("leading");
        assert_eq!(leading.pattern, "*domain.test/path");
        assert!(leading.matches(
            "https://sub.domain.test/path/x",
            "sub.domain.test/path/x",
            "/path/x"
        ));
        assert!(leading.matches("https://domain.test/path", "domain.test/path", "/path"));
    }
}
