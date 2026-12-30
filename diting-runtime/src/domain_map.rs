use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_ENTRIES: usize = 4096;
const MAX_HOSTS_PER_IP: usize = 16;
const MIN_TTL: Duration = Duration::from_secs(30);
const MAX_TTL: Duration = Duration::from_secs(3600);

struct Entry {
    hosts: HashMap<String, Instant>,
}

#[derive(Default)]
pub struct DomainMap {
    entries: Mutex<HashMap<IpAddr, Entry>>,
}

impl DomainMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn remember(&self, ip: IpAddr, host: &str, ttl_secs: u32) {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.len() > 253 || host.contains(char::is_whitespace) {
            return;
        }
        let ttl = Duration::from_secs(u64::from(ttl_secs)).clamp(MIN_TTL, MAX_TTL);
        let now = Instant::now();
        let expires = now + ttl;
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if entries.len() >= MAX_ENTRIES && !entries.contains_key(&ip) {
            entries.retain(|_, entry| entry.hosts.values().any(|expiry| *expiry > now));
        }
        if entries.len() >= MAX_ENTRIES && !entries.contains_key(&ip) {
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.hosts.values().max().copied().unwrap_or(now))
                .map(|(address, _)| *address)
            {
                entries.remove(&oldest);
            }
        }
        let entry = entries.entry(ip).or_insert_with(|| Entry {
            hosts: HashMap::new(),
        });
        entry.hosts.retain(|_, expiry| *expiry > now);
        if !entry.hosts.contains_key(&host) && entry.hosts.len() >= MAX_HOSTS_PER_IP {
            if let Some(oldest) = entry
                .hosts
                .iter()
                .min_by_key(|(_, expiry)| **expiry)
                .map(|(host, _)| host.clone())
            {
                entry.hosts.remove(&oldest);
            }
        }
        entry.hosts.insert(host, expires);
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let now = Instant::now();
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let entry = entries.get(&ip)?;
        let mut live = entry
            .hosts
            .iter()
            .filter(|(_, expiry)| **expiry > now)
            .map(|(host, _)| host);
        let first = live.next()?;
        if live.next().is_some() {
            return None;
        }
        Some(first.clone())
    }

    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }

    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_remembered_domain_is_normalized() {
        let map = DomainMap::new();
        let ip: IpAddr = "1.2.3.4".parse().expect("ip");
        map.remember(ip, "Example.COM.", 300);
        assert_eq!(map.lookup(ip).as_deref(), Some("example.com"));
    }

    #[test]
    fn a_blank_domain_is_ignored() {
        let map = DomainMap::new();
        let ip: IpAddr = "1.2.3.4".parse().expect("ip");
        map.remember(ip, "  ", 300);
        assert_eq!(map.lookup(ip), None);
        assert!(map.is_empty());
    }

    #[test]
    fn clearing_drops_every_mapping() {
        let map = DomainMap::new();
        let ip: IpAddr = "1.2.3.4".parse().expect("ip");
        map.remember(ip, "example.com", 300);
        assert_eq!(map.len(), 1);
        map.clear();
        assert_eq!(map.lookup(ip), None);
    }

    #[test]
    fn a_shared_ip_keeps_every_live_host_and_stays_unambiguous() {
        let map = DomainMap::new();
        let ip: IpAddr = "1.2.3.4".parse().expect("ip");
        map.remember(ip, "first.example", 300);
        map.remember(ip, "second.example", 300);
        assert_eq!(
            map.lookup(ip),
            None,
            "a shared IP must not pick one of several live hosts"
        );
        assert_eq!(map.len(), 1);

        let repeated = DomainMap::new();
        repeated.remember(ip, "Example.COM.", 300);
        repeated.remember(ip, "example.com", 600);
        assert_eq!(repeated.lookup(ip).as_deref(), Some("example.com"));
    }
}
