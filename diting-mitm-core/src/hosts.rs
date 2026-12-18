use std::collections::HashMap;
use std::net::IpAddr;

pub const IP_ADDRESS: &str = "<ip-address>";
pub const IPV4_ADDRESS: &str = "<ipv4-address>";
pub const IPV6_ADDRESS: &str = "<ipv6-address>";
pub const SIMPLE_HOSTNAME: &str = "<simple-hostname>";
const HOST_TOKENS: [&str; 4] = [IP_ADDRESS, IPV4_ADDRESS, IPV6_ADDRESS, SIMPLE_HOSTNAME];
const HTTPS_PORT: u16 = 443;
const HTTP_PORT: u16 = 80;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostEntry {
    pub pattern: String,
    pub exclude: bool,
    pub bare: bool,
    pub port: u16,
}

#[derive(Clone, Debug)]
pub struct HostListParse {
    pub list: HostList,
    pub errors: Vec<String>,
}

/// A Surge/Concord style MITM hostname list. Entries match in file order, so an
/// exclusion only carves out hosts when it comes before a wider entry.
#[derive(Clone, Debug, Default)]
pub struct HostList {
    entries: Vec<HostEntry>,
    index: HostIndex,
}

#[derive(Clone, Copy, Debug)]
struct RuleMeta {
    pos: u32,
    port: u16,
    bare: bool,
    exclude: bool,
}

impl RuleMeta {
    fn covers(self, port: u16, sniffed: bool) -> bool {
        if self.bare {
            return self.exclude || sniffed || port == HTTPS_PORT || port == HTTP_PORT;
        }
        self.port == 0 || self.port == port
    }

    fn covers_all(self) -> bool {
        (self.bare && self.exclude) || (!self.bare && self.port == 0)
    }

    fn shadows(self, next: RuleMeta) -> bool {
        if self.covers_all() {
            return true;
        }
        if self.bare {
            return (next.bare && !next.exclude)
                || (!next.bare && (next.port == HTTP_PORT || next.port == HTTPS_PORT));
        }
        !next.bare && next.port == self.port
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenKind {
    IpAddress,
    Ipv4Address,
    Ipv6Address,
    SimpleHostname,
}

#[derive(Clone, Copy, Debug)]
struct TokenRule {
    meta: RuleMeta,
    kind: TokenKind,
}

#[derive(Clone, Debug)]
struct CompiledGlob {
    meta: RuleMeta,
    pattern: Box<str>,
}

#[derive(Clone, Debug, Default)]
struct GlobBucket {
    by_suffix: HashMap<Box<str>, Vec<CompiledGlob>>,
    unanchored: Vec<CompiledGlob>,
}

impl GlobBucket {
    fn push(&mut self, glob: CompiledGlob) {
        if let Some(suffix) = fixed_glob_suffix(&glob.pattern) {
            self.by_suffix
                .entry(Box::from(suffix))
                .or_default()
                .push(glob);
        } else {
            self.unanchored.push(glob);
        }
    }

    fn check_unanchored(
        &self,
        host: &str,
        port: u16,
        sniffed: bool,
        best: &mut Option<(u32, bool)>,
    ) {
        let limit = best_pos(*best);
        for rule in &self.unanchored {
            if rule.meta.pos >= limit {
                break;
            }
            if rule.meta.covers(port, sniffed) && glob(&rule.pattern, host) {
                update_best(best, rule.meta);
                break;
            }
        }
    }

    fn check_suffix(
        &self,
        suffix: &str,
        host: &str,
        port: u16,
        sniffed: bool,
        best: &mut Option<(u32, bool)>,
    ) {
        let Some(rules) = self.by_suffix.get(suffix) else {
            return;
        };
        let limit = best_pos(*best);
        for rule in rules {
            if rule.meta.pos >= limit {
                break;
            }
            if rule.meta.covers(port, sniffed) && glob(&rule.pattern, host) {
                update_best(best, rule.meta);
                break;
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
struct HostIndex {
    includes_any: bool,
    any_port_include: bool,
    bare_include: bool,
    include_ports: Vec<u16>,
    any_port_exclude: bool,
    exclude_ports: Vec<u16>,
    any_host: Vec<RuleMeta>,
    exact: HashMap<Box<str>, Vec<RuleMeta>>,
    suffix: HashMap<Box<str>, Vec<RuleMeta>>,
    any_port_globs: GlobBucket,
    fixed_port_globs: HashMap<u16, GlobBucket>,
    tokens: Vec<TokenRule>,
}

impl HostIndex {
    fn build(entries: &[HostEntry]) -> HostIndex {
        let mut idx = HostIndex::default();
        for (i, entry) in entries.iter().enumerate() {
            let meta = RuleMeta {
                pos: u32::try_from(i).unwrap_or(u32::MAX),
                port: entry.port,
                bare: entry.bare,
                exclude: entry.exclude,
            };
            idx.record_coverage(meta);
            idx.insert_entry(&entry.pattern, meta);
        }
        idx.include_ports.sort_unstable();
        idx.include_ports.dedup();
        idx.exclude_ports.sort_unstable();
        idx.exclude_ports.dedup();
        idx
    }

    fn record_coverage(&mut self, meta: RuleMeta) {
        if !meta.exclude {
            self.includes_any = true;
            if meta.bare {
                self.bare_include = true;
            } else if meta.port == 0 {
                self.any_port_include = true;
            } else {
                self.include_ports.push(meta.port);
            }
        } else if meta.bare || meta.port == 0 {
            self.any_port_exclude = true;
        } else {
            self.exclude_ports.push(meta.port);
        }
    }

    fn insert_entry(&mut self, pattern: &str, meta: RuleMeta) {
        if pattern.starts_with('<') {
            if let Some(kind) = parse_token_kind(pattern) {
                let shadowed = self
                    .tokens
                    .iter()
                    .any(|prev| prev.kind == kind && prev.meta.shadows(meta));
                if !shadowed {
                    self.tokens.push(TokenRule { meta, kind });
                }
            }
            return;
        }
        if pattern.is_empty() {
            return;
        }
        if !pattern.contains(['*', '?']) {
            push_rule(self.exact.entry(Box::from(pattern)).or_default(), meta);
            return;
        }
        if pattern.bytes().all(|b| b == b'*') {
            push_rule(&mut self.any_host, meta);
            return;
        }
        if let Some(rest) = pattern.strip_prefix("*.") {
            if !rest.contains(['*', '?']) {
                push_rule(self.suffix.entry(Box::from(rest)).or_default(), meta);
                return;
            }
        }
        let compiled = CompiledGlob {
            meta,
            pattern: Box::from(pattern),
        };
        if !meta.bare && meta.port != 0 {
            self.fixed_port_globs
                .entry(meta.port)
                .or_default()
                .push(compiled);
        } else {
            self.any_port_globs.push(compiled);
        }
    }

    fn can_include_port(&self, port: u16, sniffed: bool) -> bool {
        self.includes_any
            && (self.any_port_include
                || (self.bare_include && (sniffed || port == HTTPS_PORT || port == HTTP_PORT))
                || self.include_ports.binary_search(&port).is_ok())
    }

    fn can_exclude_port(&self, port: u16) -> bool {
        self.any_port_exclude || self.exclude_ports.binary_search(&port).is_ok()
    }

    fn first_exclude(&self, host: &str, port: u16, sniffed: bool) -> Option<bool> {
        let stripped = host.strip_suffix('.').unwrap_or(host);
        if stripped.is_empty() {
            return None;
        }
        let lowered = stripped.to_ascii_lowercase();
        let mut best: Option<(u32, bool)> = None;
        check_rules(&self.any_host, port, sniffed, &mut best);
        if let Some(rules) = self.exact.get(lowered.as_str()) {
            check_rules(rules, port, sniffed, &mut best);
        }
        let port_bucket = self.fixed_port_globs.get(&port);
        let check_dots = !self.suffix.is_empty()
            || !self.any_port_globs.by_suffix.is_empty()
            || port_bucket.is_some_and(|bucket| !bucket.by_suffix.is_empty());
        if check_dots {
            for (dot, &byte) in lowered.as_bytes().iter().enumerate() {
                if byte != b'.' {
                    continue;
                }
                let tail = &lowered[dot + 1..];
                if let Some(rules) = self.suffix.get(tail) {
                    check_rules(rules, port, sniffed, &mut best);
                }
                if !self.any_port_globs.by_suffix.is_empty() {
                    self.any_port_globs
                        .check_suffix(tail, &lowered, port, sniffed, &mut best);
                }
                if let Some(bucket) = port_bucket {
                    if !bucket.by_suffix.is_empty() {
                        bucket.check_suffix(tail, &lowered, port, sniffed, &mut best);
                    }
                }
            }
        }
        if !self.any_port_globs.unanchored.is_empty() {
            self.any_port_globs
                .check_unanchored(&lowered, port, sniffed, &mut best);
        }
        if let Some(bucket) = port_bucket {
            if !bucket.unanchored.is_empty() {
                bucket.check_unanchored(&lowered, port, sniffed, &mut best);
            }
        }
        self.check_tokens(&lowered, port, sniffed, &mut best);
        best.map(|(_, exclude)| exclude)
    }

    fn check_tokens(&self, host: &str, port: u16, sniffed: bool, best: &mut Option<(u32, bool)>) {
        let limit = best_pos(*best);
        let Some(first) = self.tokens.first() else {
            return;
        };
        if first.meta.pos >= limit {
            return;
        }
        let ip = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .ok();
        let simple = ip.is_none() && !host.contains('.');
        for rule in &self.tokens {
            if rule.meta.pos >= limit {
                break;
            }
            if !rule.meta.covers(port, sniffed) {
                continue;
            }
            let matched = match rule.kind {
                TokenKind::IpAddress => ip.is_some(),
                TokenKind::Ipv4Address => ip.is_some_and(|ip| ip.is_ipv4()),
                TokenKind::Ipv6Address => ip.is_some_and(|ip| ip.is_ipv6()),
                TokenKind::SimpleHostname => simple,
            };
            if matched {
                update_best(best, rule.meta);
                break;
            }
        }
    }
}

fn best_pos(best: Option<(u32, bool)>) -> u32 {
    best.map_or(u32::MAX, |(pos, _)| pos)
}

fn update_best(best: &mut Option<(u32, bool)>, meta: RuleMeta) {
    if best.is_none_or(|(pos, _)| meta.pos < pos) {
        *best = Some((meta.pos, meta.exclude));
    }
}

fn push_rule(list: &mut Vec<RuleMeta>, next: RuleMeta) {
    if list.iter().any(|prev| prev.shadows(next)) {
        return;
    }
    list.push(next);
}

fn check_rules(rules: &[RuleMeta], port: u16, sniffed: bool, best: &mut Option<(u32, bool)>) {
    let limit = best_pos(*best);
    for &rule in rules {
        if rule.pos >= limit {
            break;
        }
        if rule.covers(port, sniffed) {
            update_best(best, rule);
            break;
        }
    }
}

fn parse_token_kind(pattern: &str) -> Option<TokenKind> {
    match pattern {
        IP_ADDRESS => Some(TokenKind::IpAddress),
        IPV4_ADDRESS => Some(TokenKind::Ipv4Address),
        IPV6_ADDRESS => Some(TokenKind::Ipv6Address),
        SIMPLE_HOSTNAME => Some(TokenKind::SimpleHostname),
        _ => None,
    }
}

fn fixed_glob_suffix(pattern: &str) -> Option<&str> {
    let last_wild = pattern.rfind(['*', '?'])?;
    let tail = &pattern[last_wild + 1..];
    let dot = tail.find('.')?;
    Some(&tail[dot + 1..])
}

impl HostList {
    pub fn parse(content: &str) -> Result<Self, String> {
        let parsed = Self::parse_detailed(content);
        if parsed.errors.is_empty() {
            Ok(parsed.list)
        } else {
            Err(parsed.errors.join("; "))
        }
    }

    /// Parses every line, retaining valid entries and returning diagnostics for
    /// the rejected ones.
    pub fn parse_detailed(content: &str) -> HostListParse {
        let mut entries = Vec::new();
        let mut errors = Vec::new();
        for (line_number, raw) in content.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            for (at, item) in line
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .enumerate()
            {
                match parse_host_entry(item) {
                    Ok(entry) => entries.push(entry),
                    Err(reason) => {
                        errors.push(format!(
                            "hostname line {} item {}: {reason}",
                            line_number + 1,
                            at + 1
                        ));
                    }
                }
            }
        }
        let index = HostIndex::build(&entries);
        HostListParse {
            list: HostList { entries, index },
            errors,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn includes_any(&self) -> bool {
        self.index.includes_any
    }

    /// A bare entry covers 443 and 80.
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.find(host, port, false)
    }

    /// A bare entry covers any port when the host came from sniffing bytes.
    pub fn matches_sniffed(&self, host: &str, port: u16) -> bool {
        self.find(host, port, true)
    }

    pub fn excludes(&self, host: &str, port: u16) -> bool {
        if !self.index.can_exclude_port(port) {
            return false;
        }
        self.index.first_exclude(host, port, false) == Some(true)
    }

    fn find(&self, host: &str, port: u16, sniffed: bool) -> bool {
        if !self.index.can_include_port(port, sniffed) {
            return false;
        }
        self.index.first_exclude(host, port, sniffed) == Some(false)
    }
}

fn parse_host_entry(item: &str) -> Result<HostEntry, String> {
    let (exclude, mut item) = if let Some(rest) = item.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = item.strip_prefix("@@") {
        (true, rest)
    } else if let Some(rest) = item.strip_prefix('!') {
        (true, rest)
    } else {
        (false, item)
    };
    item = item.trim();
    if let Some(rest) = item.strip_prefix("||") {
        item = rest;
    }
    item = item.trim_end_matches('^');
    let item = item.trim();
    if item.starts_with('<') {
        let token = HOST_TOKENS
            .into_iter()
            .find(|token| item.eq_ignore_ascii_case(token))
            .ok_or_else(|| "unknown token".to_string())?;
        return Ok(HostEntry {
            pattern: token.to_string(),
            exclude,
            bare: true,
            port: 0,
        });
    }
    let (host, port) = split_host_pattern(item)?;
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    if let Some(bad) = host.chars().find(|c| !is_host_pattern_char(*c)) {
        return Err(format!("unsupported character U+{:04X}", bad as u32));
    }
    Ok(HostEntry {
        pattern: host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase(),
        exclude,
        bare: port.is_none(),
        port: port.unwrap_or(0),
    })
}

fn split_host_pattern(item: &str) -> Result<(&str, Option<u16>), String> {
    if let Some(rest) = item.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "unclosed bracket".to_string())?;
        if tail.is_empty() {
            return Ok((host, None));
        }
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| format!("unexpected {tail} after the address"))?;
        return Ok((host, Some(parse_port(port)?)));
    }
    if item.matches(':').count() != 1 {
        return Ok((item, None));
    }
    let (host, port) = item.split_once(':').unwrap_or((item, ""));
    Ok((host, Some(parse_port(port)?)))
}

fn parse_port(text: &str) -> Result<u16, String> {
    text.parse::<u16>()
        .map_err(|_| format!("invalid port {text:?}"))
}

fn is_host_pattern_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._*?:".contains(c)
}

/// `*` and `?` over bytes; the name has already been lower-cased.
pub fn glob(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let (mut p, mut n) = (0, 0);
    let mut star: Option<usize> = None;
    let mut mark = 0;
    while n < name.len() {
        match pattern.get(p) {
            Some(b'?') => {
                p += 1;
                n += 1;
            }
            Some(b'*') => {
                star = Some(p);
                mark = n;
                p += 1;
            }
            Some(&c) if c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => match star {
                Some(at) => {
                    p = at + 1;
                    mark += 1;
                    n = mark;
                }
                None => return false,
            },
        }
    }
    while pattern.get(p) == Some(&b'*') {
        p += 1;
    }
    p == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(items: &[&str]) -> (HostList, Vec<String>) {
        let content = items.join("\n");
        let result = HostList::parse_detailed(&content);
        (result.list, result.errors)
    }

    #[test]
    fn follows_surge_semantics() {
        let (list, errors) = parsed(&[
            "-skip.example.com",
            "*.example.com, api.other.test:8443",
            "all.ports.test:0",
            "[2001:db8::1]:443",
            "10.0.0.?",
        ]);
        assert!(errors.is_empty(), "{errors:?}");
        let cases = [
            ("a.example.com", 443, true),
            ("A.Example.COM.", 443, true),
            ("a.b.example.com", 443, true),
            ("example.com", 443, false),
            ("a.example.com", 80, true),
            ("a.example.com", 8443, false),
            ("skip.example.com", 443, false),
            ("skip.example.com", 80, false),
            ("api.other.test", 8443, true),
            ("api.other.test", 443, false),
            ("all.ports.test", 22, true),
            ("2001:db8::1", 443, true),
            ("10.0.0.7", 443, true),
            ("10.0.0.17", 443, false),
            ("", 443, false),
        ];
        for (host, port, want) in cases {
            assert_eq!(list.matches(host, port), want, "{host}:{port}");
        }
    }

    #[test]
    fn tokens_stand_for_kinds_of_host() {
        let (list, errors) = parsed(&["-<ip-address>, *"]);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(!list.matches("203.0.113.9", 443));
        assert!(!list.matches("2001:db8::1", 443));
        assert!(list.matches("a.example.com", 443));
        let cases = [
            ("<IPv4-Address>", "203.0.113.9", true),
            ("<ipv4-address>", "2001:db8::1", false),
            ("<ipv6-address>", "[2001:db8::1]", true),
            ("<ipv6-address>", "203.0.113.9", false),
            ("<simple-hostname>", "printer", true),
            ("<simple-hostname>", "a.example.com", false),
            ("<simple-hostname>", "203.0.113.9", false),
        ];
        for (token, host, want) in cases {
            let (list, errors) = parsed(&[token]);
            assert!(errors.is_empty(), "{errors:?}");
            assert_eq!(list.matches(host, 443), want, "{token} {host}");
        }
        let (_, errors) = parsed(&["<any-host>"]);
        assert_eq!(errors.len(), 1, "{errors:?}");
    }

    #[test]
    fn order_decides() {
        let (list, _) = parsed(&["*", "-a.test"]);
        assert!(list.matches("a.test", 443));
        let (list, _) = parsed(&["-a.test", "*"]);
        assert!(!list.matches("a.test", 443));
    }

    #[test]
    fn reports_bad_entries_but_keeps_good_ones() {
        let (list, errors) = parsed(&[
            "good.test",
            "bad host.test",
            "x.test:99999",
            "<ip-address>:443",
            "[::1",
        ]);
        assert_eq!(errors.len(), 4, "{errors:?}");
        assert!(list.matches("good.test", 443));
    }

    #[test]
    fn glob_cases() {
        let cases = [
            ("*", "anything.at.all", true),
            ("*.a.test", "x.a.test", true),
            ("*.a.test", "a.test", false),
            ("a*c", "abbbc", true),
            ("a*c", "abbbd", false),
            ("?.a.test", "x.a.test", true),
            ("?.a.test", "xy.a.test", false),
            ("*x*y*", "1x2y3", true),
        ];
        for (pattern, name, want) in cases {
            assert_eq!(glob(pattern, name), want, "{pattern} {name}");
        }
    }

    #[test]
    fn same_name_multi_port_and_wildcard_precedence() {
        let (list, errors) = parsed(&["-api.a.test:8443,api.a.test:0,-*.a.test"]);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(!list.matches("API.A.TEST.", 8443));
        assert!(list.excludes("API.A.TEST.", 8443));
        assert!(list.matches("API.A.TEST.", 443));
        assert!(!list.excludes("API.A.TEST.", 443));

        let (swapped, errors) = parsed(&["api.a.test:0,-api.a.test:8443,-*.a.test"]);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(swapped.matches("API.A.TEST.", 8443));
        assert!(!swapped.excludes("API.A.TEST.", 8443));

        let (wide_first, _) = parsed(&["*.a.test,-x.a.test"]);
        assert!(wide_first.matches("x.a.test", 443));
        assert!(!wide_first.excludes("x.a.test", 443));
        let (excl_first, _) = parsed(&["-x.a.test,*.a.test"]);
        assert!(!excl_first.matches("x.a.test", 443));
        assert!(excl_first.excludes("x.a.test", 443));
        assert!(excl_first.matches("a.b.a.test", 443));
        assert!(!excl_first.matches("a.test", 443));

        let (bare, _) = parsed(&["-neg.a.test,pos.a.test"]);
        assert!(!bare.matches("pos.a.test", 8443));
        assert!(bare.matches_sniffed("pos.a.test", 8443));
        assert!(bare.excludes("neg.a.test", 8443));
        assert!(!bare.matches_sniffed("neg.a.test", 8443));
    }

    #[test]
    fn supports_clash_style_aliases_and_bracketed_ipv6() {
        let parsed =
            HostList::parse("!private.example.com\n||public.example.com^\n@@skip.example.com")
                .expect("parse");
        assert!(!parsed.matches("private.example.com", 443));
        assert!(parsed.matches("public.example.com", 443));
        assert!(!parsed.matches("skip.example.com", 443));
        let ipv6 = HostList::parse("[2001:db8::1]:443").expect("parse");
        assert!(ipv6.matches("2001:db8::1", 443));
        assert!(!ipv6.matches("2001:db8::1", 80));
    }
}
