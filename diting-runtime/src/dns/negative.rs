use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use diting_dns_wire::question_key;

pub const NEGATIVE_TTL_NS: i64 = 3_000_000_000;
pub const MAX_ENTRIES: usize = 4096;

struct Entry {
    expires_ns: i64,
    seq: u64,
    error: String,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<Vec<u8>, Entry>,
    expirations: BTreeMap<(i64, u64), Vec<u8>>,
    next_seq: u64,
}

#[derive(Default)]
pub struct NegativeCache {
    inner: Mutex<Inner>,
}

impl NegativeCache {
    pub fn get(&self, query: &[u8], now_ns: i64) -> Option<String> {
        let key = question_key(query)?.key;
        let mut inner = self.lock();
        let expires = inner.entries.get(&key).map(|entry| entry.expires_ns);
        match expires {
            Some(expires_ns) if expires_ns > now_ns => {
                inner.entries.get(&key).map(|entry| entry.error.clone())
            }
            Some(_) => {
                if let Some(entry) = inner.entries.remove(&key) {
                    inner.expirations.remove(&(entry.expires_ns, entry.seq));
                }
                None
            }
            None => None,
        }
    }

    pub fn put(&self, query: &[u8], error: &str, now_ns: i64) {
        let Some(key) = question_key(query).map(|key| key.key) else {
            return;
        };
        let mut inner = self.lock();
        Self::purge_expired(&mut inner, now_ns);
        if let Some(entry) = inner.entries.remove(&key) {
            inner.expirations.remove(&(entry.expires_ns, entry.seq));
        }
        while inner.entries.len() >= MAX_ENTRIES {
            if !Self::evict_oldest(&mut inner) {
                break;
            }
        }
        let seq = inner.next_seq;
        inner.next_seq = inner.next_seq.wrapping_add(1);
        let expires_ns = now_ns.saturating_add(NEGATIVE_TTL_NS);
        inner.expirations.insert((expires_ns, seq), key.clone());
        inner.entries.insert(
            key,
            Entry {
                expires_ns,
                seq,
                error: error.to_string(),
            },
        );
    }

    pub fn remove(&self, query: &[u8]) {
        if let Some(key) = question_key(query).map(|key| key.key) {
            let mut inner = self.lock();
            if let Some(entry) = inner.entries.remove(&key) {
                inner.expirations.remove(&(entry.expires_ns, entry.seq));
            }
        }
    }

    pub fn clear(&self) {
        let mut inner = self.lock();
        inner.entries.clear();
        inner.expirations.clear();
    }

    fn purge_expired(inner: &mut Inner, now_ns: i64) {
        while let Some((&(expires_ns, _), _)) = inner.expirations.iter().next() {
            if expires_ns > now_ns {
                break;
            }
            Self::evict_oldest(inner);
        }
    }

    fn evict_oldest(inner: &mut Inner) -> bool {
        let Some(((expires_ns, seq), key)) = inner.expirations.pop_first() else {
            return false;
        };
        if inner
            .entries
            .get(&key)
            .is_some_and(|entry| entry.expires_ns == expires_ns && entry.seq == seq)
        {
            inner.entries.remove(&key);
        }
        true
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|error| error.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::build_query;

    #[test]
    fn an_error_is_served_until_the_ttl_expires() {
        let cache = NegativeCache::default();
        let query = build_query("example.com.", 1).expect("valid name");
        assert!(cache.get(&query, 10).is_none());
        cache.put(&query, "timed out", 10);
        assert_eq!(cache.get(&query, 20).as_deref(), Some("timed out"));
        assert!(cache.get(&query, NEGATIVE_TTL_NS + 11).is_none());
    }

    #[test]
    fn different_query_ids_share_one_entry() {
        let cache = NegativeCache::default();
        let first = build_query("example.com.", 1).expect("valid name");
        let mut second = first.clone();
        second[0] ^= 0xff;
        second[1] ^= 0xff;
        cache.put(&first, "boom", 0);
        assert_eq!(cache.get(&second, 1).as_deref(), Some("boom"));
        cache.remove(&second);
        assert!(cache.get(&first, 2).is_none());
    }

    #[test]
    fn a_full_cache_evicts_the_oldest_entry_and_purges_expired_ones() {
        let cache = NegativeCache::default();
        let mut queries = Vec::with_capacity(MAX_ENTRIES + 1);
        for index in 0..=MAX_ENTRIES {
            let query = build_query(&format!("host{index}.example."), 1).expect("valid name");
            cache.put(&query, "err", 0);
            queries.push(query);
        }
        assert!(cache.get(&queries[0], 1).is_none(), "oldest was evicted");
        assert_eq!(cache.get(&queries[MAX_ENTRIES], 1).as_deref(), Some("err"));

        let fresh = build_query("fresh.example.", 1).expect("valid name");
        cache.put(&fresh, "err", NEGATIVE_TTL_NS + 10);
        assert!(cache.get(&queries[1], NEGATIVE_TTL_NS + 11).is_none());
        assert_eq!(
            cache.get(&fresh, NEGATIVE_TTL_NS + 11).as_deref(),
            Some("err")
        );
    }
}
