use crate::bridge;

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
    bridge::normalize(kind, pattern)
}

pub fn normalize_all(rules: &[(String, String)]) -> Vec<Rule> {
    bridge::normalize_all(rules)
}

pub(crate) fn pattern_matches(pattern: &str, haystack: &str) -> bool {
    bridge::pattern_matches(pattern, haystack)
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
