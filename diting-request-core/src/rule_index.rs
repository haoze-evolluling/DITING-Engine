use std::borrow::Cow;
use std::cell::RefCell;

use diting_go_compat::netaddr::join_host_port_text;
use diting_go_compat::text::{go_lower, go_trim_space, normalize_domain};

use crate::match_rule::Decision;
use crate::rules::{pattern_matches, MatchScope, Rule};

#[derive(Default)]
struct Haystacks {
    url: String,
    host_path: String,
}

thread_local! {
    static SCRATCH: RefCell<Haystacks> = RefCell::new(Haystacks::default());
}

#[derive(Default)]
struct TrieNode {
    children: Vec<(u8, usize)>,
    literal: Option<usize>,
    wildcards: Vec<usize>,
}

struct Trie {
    nodes: Vec<TrieNode>,
}

impl Trie {
    fn new() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
        }
    }

    fn child_or_insert(&mut self, node: usize, byte: u8) -> usize {
        if let Some(&(_, next)) = self.nodes[node]
            .children
            .iter()
            .find(|(candidate, _)| *candidate == byte)
        {
            return next;
        }
        let next = self.nodes.len();
        self.nodes.push(TrieNode::default());
        self.nodes[node].children.push((byte, next));
        next
    }

    fn child(&self, node: usize, byte: u8) -> Option<usize> {
        self.nodes[node]
            .children
            .iter()
            .find(|(candidate, _)| *candidate == byte)
            .map(|&(_, next)| next)
    }
}

/// A compiled request-rule matcher that preserves the exact semantics of
/// [`crate::match_rule::decide`]: longest pattern wins, allow wins equal-length
/// ties, and the earliest rule wins remaining ties.
///
/// Rules are bucketed into per-scope byte tries keyed by their literal prefix
/// (the whole pattern for literal rules, the first segment for wildcards), so a
/// query only visits prefixes of the haystack instead of scanning every rule.
pub struct RuleIndex {
    rules: Vec<Rule>,
    url: Trie,
    host_path: Trie,
    path: Trie,
}

impl Default for RuleIndex {
    fn default() -> Self {
        Self::new(&[])
    }
}

impl RuleIndex {
    pub fn new(rules: &[Rule]) -> Self {
        let mut index = Self {
            rules: rules.to_vec(),
            url: Trie::new(),
            host_path: Trie::new(),
            path: Trie::new(),
        };
        for (rule_index, rule) in rules.iter().enumerate() {
            let trie = match rule.scope {
                MatchScope::Url => &mut index.url,
                MatchScope::HostPath => &mut index.host_path,
                MatchScope::Path => &mut index.path,
            };
            if rule.pattern.contains('*') {
                let first = rule.pattern.split('*').next().unwrap_or("");
                let mut node = 0;
                for &byte in first.as_bytes() {
                    node = trie.child_or_insert(node, byte);
                }
                trie.nodes[node].wildcards.push(rule_index);
            } else {
                let mut node = 0;
                for &byte in rule.pattern.as_bytes() {
                    node = trie.child_or_insert(node, byte);
                }
                let replace = match trie.nodes[node].literal {
                    None => true,
                    Some(existing) => better(rules, existing, rule_index),
                };
                if replace {
                    trie.nodes[node].literal = Some(rule_index);
                }
            }
        }
        index
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn decide(&self, scheme: &str, host: &str, path: &str) -> Decision {
        let lowered = go_lower(go_trim_space(host));
        let parsed = split_host_port_ref(lowered.as_ref());
        let (folded, domain_host) = match parsed {
            Some((parsed_host, port)) => {
                let normalized = normalize_domain(parsed_host);
                let domain_host = normalized.as_ref().to_string();
                let folded =
                    if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
                        normalized
                    } else {
                        Cow::Owned(join_host_port_text(normalized.as_ref(), port))
                    };
                (folded, domain_host)
            }
            None => {
                let normalized = normalize_domain(lowered.as_ref());
                let domain_host = normalized.as_ref().to_string();
                (normalized, domain_host)
            }
        };

        let path = if path.is_empty() { "/" } else { path };
        let folded_path = go_lower(path);

        if self.rules.is_empty() {
            return Decision {
                matched: false,
                blocked: false,
                pattern: String::new(),
                domain_host,
            };
        }

        let scheme_lower = go_lower(scheme);
        let best = SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            scratch.host_path.clear();
            scratch.host_path.push_str(folded.as_ref());
            scratch.host_path.push_str(folded_path.as_ref());
            scratch.url.clear();
            scratch.url.push_str(scheme_lower.as_ref());
            scratch.url.push_str("://");
            scratch.url.push_str(folded.as_ref());
            scratch.url.push_str(folded_path.as_ref());

            let mut best = None;
            self.query(&self.url, &scratch.url, &mut best);
            self.query(&self.host_path, &scratch.host_path, &mut best);
            self.query(&self.path, folded_path.as_ref(), &mut best);
            best
        });

        match best {
            Some(index) => Decision {
                matched: true,
                blocked: !self.rules[index].allow,
                pattern: self.rules[index].pattern.clone(),
                domain_host,
            },
            None => Decision {
                matched: false,
                blocked: false,
                pattern: String::new(),
                domain_host,
            },
        }
    }

    fn query(&self, trie: &Trie, haystack: &str, best: &mut Option<usize>) {
        let mut node = 0;
        self.consider_node(trie, node, haystack, best);
        for &byte in haystack.as_bytes() {
            let Some(next) = trie.child(node, byte) else {
                break;
            };
            node = next;
            self.consider_node(trie, node, haystack, best);
        }
    }

    fn consider_node(&self, trie: &Trie, node: usize, haystack: &str, best: &mut Option<usize>) {
        let node = &trie.nodes[node];
        if let Some(index) = node.literal {
            self.consider_rule(index, best);
        }
        for &index in &node.wildcards {
            if pattern_matches(&self.rules[index].pattern, haystack) {
                self.consider_rule(index, best);
            }
        }
    }

    fn consider_rule(&self, index: usize, best: &mut Option<usize>) {
        let replace = match *best {
            None => true,
            Some(current) => better(&self.rules, current, index),
        };
        if replace {
            *best = Some(index);
        }
    }
}

/// Allocation-free counterpart of `diting_go_compat::netaddr::split_host_port`
/// that only distinguishes successful parses (the callers fall back to the
/// whole folded host on malformed input).
fn split_host_port_ref(hostport: &str) -> Option<(&str, &str)> {
    let bytes = hostport.as_bytes();
    let index = hostport.rfind(':')?;
    let (host_start, host_end) = if bytes[0] == b'[' {
        let end = hostport.find(']')?;
        if end + 1 == bytes.len() || end + 1 != index {
            return None;
        }
        (1, end)
    } else {
        if bytes[..index].contains(&b':') {
            return None;
        }
        (0, index)
    };
    let bracket_from = if host_start == 1 { 1 } else { 0 };
    let close_from = if host_start == 1 { host_end + 1 } else { 0 };
    if bytes[bracket_from..].contains(&b'[') {
        return None;
    }
    if bytes[close_from..].contains(&b']') {
        return None;
    }
    Some((&hostport[host_start..host_end], &hostport[index + 1..]))
}

fn better(rules: &[Rule], current: usize, candidate: usize) -> bool {
    let current_rule = &rules[current];
    let candidate_rule = &rules[candidate];
    let current_len = current_rule.match_len();
    let candidate_len = candidate_rule.match_len();
    if candidate_len != current_len {
        return candidate_len > current_len;
    }
    if candidate_rule.allow != current_rule.allow {
        return candidate_rule.allow;
    }
    candidate < current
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
