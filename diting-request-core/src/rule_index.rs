use crate::bridge;
use crate::match_rule::Decision;
use crate::rules::Rule;

/// A compiled request-rule matcher backed by the C++ `RuleIndex`.
pub struct RuleIndex {
    handle: u64,
}

unsafe impl Send for RuleIndex {}
unsafe impl Sync for RuleIndex {}

impl Default for RuleIndex {
    fn default() -> Self {
        Self::new(&[])
    }
}

impl Drop for RuleIndex {
    fn drop(&mut self) {
        bridge::rule_index_free(self.handle);
        self.handle = 0;
    }
}

impl RuleIndex {
    pub fn new(rules: &[Rule]) -> Self {
        Self {
            handle: bridge::rule_index_new(rules),
        }
    }

    pub fn is_empty(&self) -> bool {
        bridge::rule_index_is_empty(self.handle)
    }

    pub fn len(&self) -> usize {
        bridge::rule_index_len(self.handle)
    }

    pub fn decide(&self, scheme: &str, host: &str, path: &str) -> Decision {
        bridge::rule_index_decide(self.handle, scheme, host, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::match_rule::decide;
    use crate::rules::normalize_all;

    fn rules(items: &[(&str, &str)]) -> Vec<Rule> {
        let pairs: Vec<(String, String)> = items
            .iter()
            .map(|(kind, pattern)| (kind.to_string(), pattern.to_string()))
            .collect();
        normalize_all(&pairs)
    }

    fn assert_same(rules: &[Rule], cases: &[(&str, &str, &str)]) {
        let index = RuleIndex::new(rules);
        for &(scheme, host, path) in cases {
            assert_eq!(
                index.decide(scheme, host, path),
                decide(rules, scheme, host, path),
                "{scheme} {host} {path}"
            );
        }
    }

    #[test]
    fn matches_the_linear_implementation_across_scopes_and_ties() {
        let rules = rules(&[
            ("block", "ads.test/track"),
            ("allow", "ads.test/track/ok"),
            ("allow", "ads.test/track"),
            ("block", "https://ads.test/p"),
            ("block", "/telemetry/*"),
            ("allow", "/telemetry/collect"),
            ("block", "*.ads.test/a*b.js"),
            ("block", "*pixel*"),
            ("block", "https://tie.test/x"),
            ("allow", "https://tie.test/x"),
            ("block", "dupe.test/x"),
            ("block", "dupe.test/x"),
        ]);
        let cases = [
            ("https", "ads.test", "/track/ok"),
            ("https", "ads.test", "/track/no"),
            ("http", "ads.test", "/track"),
            ("https", "ads.test:443", "/p"),
            ("http", "ads.test:443", "/p"),
            ("HTTPS", "ads.test:443", "/p"),
            ("HTTPS", "ads.test", "/p"),
            ("https", " A.Test ", "/telemetry/collect"),
            ("https", "a.test", "/telemetry/other"),
            ("https", "x.ads.test", "/a/b.js"),
            ("https", "any.test", "/pixel.gif"),
            ("https", "tie.test", "/x"),
            ("https", "dupe.test", "/x"),
            ("https", "other.test", ""),
            ("https", "a.test:8443", "/x"),
            ("https", "[::1]:443", "/x"),
            ("https", "ads.test.", "/track"),
            ("http", "ads.test.:80", "/track"),
            ("https", "a.test.:8443", "/x"),
        ];
        assert_same(&rules, &cases);
        assert_same(&[], &cases);

        let subdomain = decide(&rules, "https", "x.ads.test", "/a/b.js");
        assert!(subdomain.matched && subdomain.blocked);
        assert_eq!(subdomain.pattern, "*.ads.test/a*b.js");
        let keyword = decide(&rules, "https", "any.test", "/pixel.gif");
        assert!(keyword.matched && keyword.blocked);
        assert_eq!(keyword.pattern, "*pixel*");
        let index = RuleIndex::new(&rules);
        assert_eq!(index.decide("https", "x.ads.test", "/a/b.js"), subdomain);
        assert_eq!(index.decide("https", "any.test", "/pixel.gif"), keyword);
    }

    #[test]
    fn trailing_dot_hosts_match_indexed_rules() {
        let rules = rules(&[
            ("block", "https://ads.test/spy"),
            ("block", "ads.test./track"),
            ("block", "https://port.test.:8443/p"),
        ]);
        let index = RuleIndex::new(&rules);
        for (scheme, host, path) in [
            ("https", "ads.test.", "/spy"),
            ("https", "ads.test.:443", "/spy"),
            ("https", "ads.test.", "/track"),
            ("https", "port.test.:8443", "/p"),
        ] {
            let linear = decide(&rules, scheme, host, path);
            assert!(linear.matched && linear.blocked, "{scheme} {host} {path}");
            assert_eq!(index.decide(scheme, host, path), linear);
        }
    }

    #[test]
    fn wildcard_and_unicode_rules_stay_equivalent() {
        let rules = rules(&[
            ("block", "example.test/a*b*c"),
            ("block", "example.test/*end"),
            ("block", "example.test/pre*"),
            ("allow", "example.test/a*b"),
            ("block", "/Äpfel/*"),
            ("block", "例え.test/広告"),
        ]);
        let cases = [
            ("https", "example.test", "/a/x/b/y/c"),
            ("https", "example.test", "/a/b"),
            ("https", "example.test", "/the-end"),
            ("https", "example.test", "/pre"),
            ("https", "example.test", "/prefix/more"),
            ("https", "例え.test", "/広告/1"),
            ("https", "例え.test", "/広告"),
            ("https", "EXAMPLE.TEST", "/A/B/C"),
            ("https", "example.test", "/äpfel/foo"),
        ];
        assert_same(&rules, &cases);
    }

    #[test]
    fn a_generated_rule_mix_stays_equivalent() {
        let patterns = [
            "ads.test/x",
            "ads.test/x/y",
            "https://ads.test/x",
            "http://ads.test/x",
            "*.ads.test/*",
            "*track*",
            "/a/b",
            "/a/*",
            "example.test/a*b",
            "example.test/a*c",
            "other.test",
        ];
        let rules = rules(
            &patterns
                .iter()
                .enumerate()
                .map(|(index, pattern)| (if index % 3 == 0 { "allow" } else { "block" }, *pattern))
                .collect::<Vec<_>>(),
        );
        let mut cases = Vec::new();
        for scheme in ["http", "https", "HTTPS"] {
            for host in [
                "ads.test",
                "ads.test:443",
                "ads.test:80",
                "sub.ads.test",
                "example.test",
                "other.test",
                "other.test:8443",
            ] {
                for path in ["/", "/a/b", "/a/c", "/x/y", "/x", "/track/1", "/A/B"] {
                    cases.push((scheme, host, path));
                }
            }
        }
        assert_same(&rules, &cases);
    }
}
