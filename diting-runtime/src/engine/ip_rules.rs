use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use super::Engine;

const NO_NODE: u32 = u32::MAX;
const NO_RULE: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    is_allow: bool,
    cidr: String,
}

#[derive(Debug)]
struct TrieNode {
    children: [u32; 2],
    rule: u32,
}

#[derive(Debug)]
struct PrefixTrie {
    bits: u8,
    nodes: Vec<TrieNode>,
}

impl PrefixTrie {
    fn new(bits: u8) -> Self {
        Self {
            bits,
            nodes: vec![TrieNode {
                children: [NO_NODE; 2],
                rule: NO_RULE,
            }],
        }
    }

    fn insert(&mut self, network: u128, prefix: u8, rule: u32, is_allow: bool, rules: &[Rule]) {
        let mut node = 0u32;
        for shift in (self.bits - prefix..self.bits).rev() {
            let bit = ((network >> shift) & 1) as usize;
            let next = self.nodes[node as usize].children[bit];
            node = if next == NO_NODE {
                let created = self.nodes.len() as u32;
                self.nodes.push(TrieNode {
                    children: [NO_NODE; 2],
                    rule: NO_RULE,
                });
                self.nodes[node as usize].children[bit] = created;
                created
            } else {
                next
            };
        }
        let existing = self.nodes[node as usize].rule;
        let replace = existing == NO_RULE || (is_allow && !rules[existing as usize].is_allow);
        if replace {
            self.nodes[node as usize].rule = rule;
        }
    }

    fn lookup(&self, address: u128) -> Option<u32> {
        let mut node = 0u32;
        let mut best = self.nodes[0].rule;
        for shift in (0..self.bits).rev() {
            let bit = ((address >> shift) & 1) as usize;
            let next = self.nodes[node as usize].children[bit];
            if next == NO_NODE {
                break;
            }
            node = next;
            let rule = self.nodes[node as usize].rule;
            if rule != NO_RULE {
                best = rule;
            }
        }
        (best != NO_RULE).then_some(best)
    }
}

#[derive(Debug)]
pub struct IpRuleStore {
    rules: Vec<Rule>,
    v4: PrefixTrie,
    v6: PrefixTrie,
}

impl Default for IpRuleStore {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            v4: PrefixTrie::new(32),
            v6: PrefixTrie::new(128),
        }
    }
}

impl IpRuleStore {
    pub fn from_json(payload: &str) -> Result<Self, String> {
        if payload.trim().is_empty() {
            return Ok(Self::default());
        }
        #[derive(serde::Deserialize)]
        struct RawRule {
            #[serde(default)]
            cidr: String,
            #[serde(default, rename = "isAllow")]
            is_allow: bool,
        }
        let decoded: Vec<RawRule> = serde_json::from_str(payload)
            .map_err(|error| format!("SetIpRules: invalid JSON: {error}"))?;
        let mut store = Self::default();
        for raw in decoded {
            let Some(parsed) = parse_rule(&raw.cidr, raw.is_allow) else {
                return Err(format!("SetIpRules: invalid CIDR {:?}", raw.cidr));
            };
            let index = store.rules.len() as u32;
            let is_allow = parsed.is_allow;
            let prefix = parsed.prefix;
            let network = parsed.network;
            store.rules.push(Rule {
                is_allow,
                cidr: parsed.cidr,
            });
            let rules = &store.rules;
            match network {
                IpAddr::V4(address) => {
                    store
                        .v4
                        .insert(u32::from(address) as u128, prefix, index, is_allow, rules)
                }
                IpAddr::V6(address) => {
                    store
                        .v6
                        .insert(u128::from(address), prefix, index, is_allow, rules)
                }
            }
        }
        Ok(store)
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn blocked<'a>(&self, ips: impl Iterator<Item = &'a str>) -> Option<String> {
        for text in ips {
            let Ok(address) = text.trim().parse::<IpAddr>() else {
                continue;
            };
            let address = unmap(address);
            if let Some(rule) = self.best(address) {
                if !rule.is_allow {
                    return Some(rule.cidr.clone());
                }
            }
        }
        None
    }

    fn best(&self, address: IpAddr) -> Option<&Rule> {
        let index = match address {
            IpAddr::V4(address) => self.v4.lookup(u32::from(address) as u128),
            IpAddr::V6(address) => self.v6.lookup(u128::from(address)),
        }?;
        self.rules.get(index as usize)
    }
}

struct ParsedRule {
    network: IpAddr,
    prefix: u8,
    is_allow: bool,
    cidr: String,
}

fn parse_rule(cidr: &str, is_allow: bool) -> Option<ParsedRule> {
    let (base, prefix) = match cidr.split_once('/') {
        Some((base, bits)) => (base, Some(bits.parse::<u8>().ok()?)),
        None => (cidr, None),
    };
    let address = unmap(base.parse::<IpAddr>().ok()?);
    let max = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let prefix = prefix.unwrap_or(max);
    if prefix > max {
        return None;
    }
    Some(ParsedRule {
        network: mask(address, prefix),
        prefix,
        is_allow,
        cidr: cidr.to_string(),
    })
}

fn unmap(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        address => address,
    }
}

fn mask4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn mask6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

fn mask(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask4(prefix))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask6(prefix))),
    }
}

impl Engine {
    pub fn set_ip_rules(&self, payload: &str) -> Result<(), String> {
        let store = IpRuleStore::from_json(payload)?;
        *self
            .ip_rules
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Arc::new(store);
        Ok(())
    }

    pub fn ip_rules(&self) -> Arc<IpRuleStore> {
        self.ip_rules
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn ip_rules_blocked<'a>(&self, ips: impl Iterator<Item = &'a str>) -> Option<String> {
        if !self.filter_dns() {
            return None;
        }
        let store = self.ip_rules();
        if store.is_empty() {
            return None;
        }
        store.blocked(ips).map(|cidr| format!("ip_rule={cidr}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_public_cidr_matches_only_its_range() {
        let store = IpRuleStore::from_json(
            r#"[{"cidr":"1.2.3.0/24","isAllow":false},{"cidr":"9.9.9.9","isAllow":false}]"#,
        )
        .expect("payload");
        assert_eq!(store.len(), 2);
        assert_eq!(
            store.blocked(["1.2.3.4"].into_iter()),
            Some("1.2.3.0/24".to_string())
        );
        assert_eq!(store.blocked(["1.2.4.4"].into_iter()), None);
        assert_eq!(
            store.blocked(["9.9.9.9"].into_iter()),
            Some("9.9.9.9".to_string())
        );
    }

    #[test]
    fn a_more_specific_allow_wins_and_ties_prefer_allow() {
        let store = IpRuleStore::from_json(
            r#"[{"cidr":"1.2.3.0/24","isAllow":false},
                {"cidr":"1.2.3.4","isAllow":true},
                {"cidr":"1.2.4.0/24","isAllow":false},
                {"cidr":"1.2.4.0/24","isAllow":true}]"#,
        )
        .expect("payload");
        assert_eq!(store.blocked(["1.2.3.4"].into_iter()), None);
        assert_eq!(
            store.blocked(["1.2.3.5"].into_iter()),
            Some("1.2.3.0/24".to_string())
        );
        assert_eq!(store.blocked(["1.2.4.9"].into_iter()), None);
    }

    #[test]
    fn ipv6_prefixes_and_ipv4_mapped_answers_match() {
        let store = IpRuleStore::from_json(r#"[{"cidr":"2001:db8::/32","isAllow":false}]"#)
            .expect("payload");
        assert_eq!(
            store.blocked(["2001:db8::1"].into_iter()),
            Some("2001:db8::/32".to_string())
        );
        assert_eq!(
            store.blocked(["::ffff:1.2.3.4"].into_iter()),
            None,
            "a mapped answer must not match an unrelated v6 prefix"
        );
    }

    #[test]
    fn longest_prefix_and_allow_ties_are_independent_of_rule_order() {
        let store = IpRuleStore::from_json(
            r#"[{"cidr":"10.0.0.0/8","isAllow":true},
                {"cidr":"10.0.0.0/8","isAllow":false},
                {"cidr":"10.1.0.0/16","isAllow":false},
                {"cidr":"10.1.2.0/24","isAllow":true},
                {"cidr":"2001:db8::/32","isAllow":true},
                {"cidr":"2001:db8:1::/48","isAllow":false}]"#,
        )
        .expect("payload");
        assert_eq!(
            store.blocked(["10.2.0.1"].into_iter()),
            None,
            "an allow rule wins a same-prefix tie regardless of order"
        );
        assert_eq!(
            store.blocked(["10.1.3.1"].into_iter()),
            Some("10.1.0.0/16".to_string())
        );
        assert_eq!(store.blocked(["10.1.2.3"].into_iter()), None);
        assert_eq!(store.blocked(["2001:db8:2::1"].into_iter()), None);
        assert_eq!(
            store.blocked(["2001:db8:1::1"].into_iter()),
            Some("2001:db8:1::/48".to_string())
        );
    }

    #[test]
    fn malformed_payloads_are_reported() {
        assert!(IpRuleStore::from_json("[").is_err());
        assert!(IpRuleStore::from_json("").expect("empty").is_empty());
    }

    #[test]
    fn invalid_cidrs_are_reported_instead_of_skipped() {
        for payload in [
            r#"[{"cidr":"10.0.0.0/33","isAllow":false}]"#,
            r#"[{"cidr":"2001:db8::/129","isAllow":false}]"#,
            r#"[{"cidr":" 10.0.0.0/8","isAllow":false}]"#,
            r#"[{"cidr":"not-a-cidr","isAllow":false}]"#,
            r#"[{"cidr":"","isAllow":false}]"#,
        ] {
            assert!(IpRuleStore::from_json(payload).is_err(), "{payload}");
        }
    }

    #[test]
    fn a_rejected_ip_rule_payload_keeps_the_previous_rules() {
        let engine = Engine::new();
        engine.set_filter_dns(true);
        engine
            .set_ip_rules(r#"[{"cidr":"1.2.3.0/24","isAllow":false}]"#)
            .expect("payload");
        assert!(engine
            .set_ip_rules(r#"[{"cidr":"1.2.3.0/99","isAllow":false}]"#)
            .is_err());
        assert_eq!(
            engine.ip_rules_blocked(["1.2.3.4"].into_iter()),
            Some("ip_rule=1.2.3.0/24".to_string())
        );
    }

    #[test]
    fn the_engine_only_blocks_while_dns_filtering_is_on() {
        let engine = Engine::new();
        engine
            .set_ip_rules(r#"[{"cidr":"1.2.3.0/24","isAllow":false}]"#)
            .expect("payload");
        assert_eq!(engine.ip_rules_blocked(["1.2.3.4"].into_iter()), None);
        engine.set_filter_dns(true);
        assert_eq!(
            engine.ip_rules_blocked(["1.2.3.4"].into_iter()),
            Some("ip_rule=1.2.3.0/24".to_string())
        );
    }
}
