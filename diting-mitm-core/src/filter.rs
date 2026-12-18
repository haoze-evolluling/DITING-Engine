use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use diting_go_compat::text::{go_lower, go_trim_space};

use crate::hosts::HostList;
use crate::pattern::match_host_pattern;
use crate::sensitive::{is_ip_address, is_sensitive_host};

pub const DEFAULT_BLACKLIST_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

pub const FAILURE_WINDOW_MS: i64 = 10 * 60 * 1000;

/// Upper bound on hosts tracked in the failure window; the oldest entry is evicted past it.
pub const MAX_FAILURE_ENTRIES: usize = 16_384;

/// Upper bound on blacklist entries; the entry closest to expiry is evicted past it.
pub const MAX_BLACKLIST_ENTRIES: usize = 16_384;
pub const MAX_PERSISTED_LINES: usize = 16_384;
pub const MAX_PERSISTED_BYTES: usize = 1024 * 1024;

const FAILURE_THRESHOLD: u32 = 3;

const CERT_REJECTED_THRESHOLD: u32 = 2;

const CERT_REJECTED_MARKERS: &[&str] = &[
    "unknown certificate",
    "certificate unknown",
    "bad certificate",
    "invalid peer certificate",
    "certificate expired",
    "certificate not valid",
    "certificate verify failed",
    "certificate signature",
];

struct Entry {
    expires_at_ms: i64,
    reason: String,
}

struct Failure {
    count: u32,
    last_seen_ms: i64,
}

#[derive(Default)]
struct State {
    allowed_uids: HashSet<i64>,
    bypass: Vec<String>,
    bypass_index: Option<HostList>,
    host_list: Option<HostList>,
    blacklist: HashMap<String, Entry>,
    blacklist_order: BTreeSet<(i64, String)>,
    failures: HashMap<String, Failure>,
    failure_order: BTreeSet<(i64, String)>,
    blacklist_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostListUpdate {
    pub accepted: usize,
    pub errors: Vec<String>,
}

pub struct BlacklistReport {
    pub host: String,
    pub reason: String,
    pub ttl_ms: i64,
    pub write_error: Option<String>,
}

pub struct FailureReport {
    pub recorded: bool,
    pub blacklisted: bool,
    pub count: u32,
    pub threshold: u32,
    pub host: String,
    pub blacklist: Option<BlacklistReport>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilterStats {
    pub interception_checks: u64,
    pub intercepted: u64,
    pub bypassed: u64,
    pub blacklist_hits: u64,
    pub failures: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterDiagnostics {
    pub stats: FilterStats,
    pub failure_reasons: BTreeMap<String, u64>,
    pub blacklist_reasons: BTreeMap<String, u64>,
    pub outcomes: BTreeMap<String, u64>,
}

#[derive(Default)]
struct Stats {
    interception_checks: AtomicU64,
    intercepted: AtomicU64,
    bypassed: AtomicU64,
    blacklist_hits: AtomicU64,
    failures: AtomicU64,
    failure_reasons: std::sync::Mutex<BTreeMap<String, u64>>,
    blacklist_reasons: std::sync::Mutex<BTreeMap<String, u64>>,
    outcomes: std::sync::Mutex<BTreeMap<String, u64>>,
}

pub struct Filter {
    state: RwLock<State>,
    persistence: std::sync::Mutex<()>,
    stats: Stats,
}

impl Default for Filter {
    fn default() -> Self {
        Self::new()
    }
}

impl Filter {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(State::default()),
            persistence: std::sync::Mutex::new(()),
            stats: Stats::default(),
        }
    }

    pub fn set_allowed_uids_csv(&self, csv: &str) -> usize {
        let mut uids = HashSet::new();
        for token in csv.split(',') {
            if let Some(uid) = parse_allowed_uid(token) {
                uids.insert(uid);
            }
        }
        let count = uids.len();
        self.write().allowed_uids = uids;
        count
    }

    pub fn is_uid_allowed(&self, uid: i64) -> bool {
        self.read().allowed_uids.contains(&uid)
    }

    pub fn has_allowed_uids(&self) -> bool {
        !self.read().allowed_uids.is_empty()
    }

    pub fn set_bypass_rules(&self, content: &str) -> usize {
        let mut clean = Vec::new();
        for line in content.split('\n') {
            let rule = go_lower(go_trim_space(line));
            if rule.is_empty() || rule.starts_with('#') || rule.starts_with("//") {
                continue;
            }
            clean.push(rule.into_owned());
        }
        let count = clean.len();
        let mut indexed = Vec::new();
        let mut can_index = true;
        for rule in &clean {
            match bypass_index_entry(rule) {
                Some(entries) => indexed.push(entries),
                None => {
                    can_index = false;
                    break;
                }
            }
        }
        let index = can_index
            .then(|| HostList::parse(&indexed.join("\n")).ok())
            .flatten();
        let mut state = self.write();
        state.bypass = clean;
        state.bypass_index = index;
        count
    }

    pub fn set_host_list(&self, content: &str) -> Result<usize, String> {
        if content.trim().is_empty() {
            self.write().host_list = None;
            return Ok(0);
        }
        let list = HostList::parse(content)?;
        let count = list.len();
        self.write().host_list = Some(list);
        Ok(count)
    }

    /// Applies the valid entries of `content` and reports every rejected item.
    pub fn set_host_list_detailed(&self, content: &str) -> HostListUpdate {
        if content.trim().is_empty() {
            self.write().host_list = None;
            return HostListUpdate::default();
        }
        let parsed = HostList::parse_detailed(content);
        let accepted = parsed.list.len();
        self.write().host_list = Some(parsed.list);
        HostListUpdate {
            accepted,
            errors: parsed.errors,
        }
    }

    pub fn host_list_configured(&self) -> bool {
        self.read().host_list.is_some()
    }

    pub fn host_matches_scope(&self, host: &str, port: u16) -> bool {
        self.read()
            .host_list
            .as_ref()
            .is_none_or(|list| list.matches(host, port))
    }

    pub fn host_matches_scope_sniffed(&self, host: &str, port: u16) -> bool {
        self.read()
            .host_list
            .as_ref()
            .is_none_or(|list| list.matches_sniffed(host, port))
    }

    pub fn allows_interception(&self, host: &str, now_ms: i64) -> bool {
        self.allows_interception_at(host, 443, now_ms)
    }

    pub fn allows_interception_at(&self, host: &str, port: u16, now_ms: i64) -> bool {
        self.allows_interception_mode(host, port, now_ms, false)
    }

    pub fn allows_interception_sniffed_at(&self, host: &str, port: u16, now_ms: i64) -> bool {
        self.allows_interception_mode(host, port, now_ms, true)
    }

    fn allows_interception_mode(&self, host: &str, port: u16, now_ms: i64, sniffed: bool) -> bool {
        self.stats
            .interception_checks
            .fetch_add(1, Ordering::Relaxed);
        let host = host_without_port(host);

        let expired = {
            let state = self.read();
            match state.blacklist.get(&host) {
                Some(entry) if now_ms < entry.expires_at_ms => {
                    self.stats.blacklist_hits.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                Some(_) => true,
                None => false,
            }
        };
        if expired {
            let mut state = self.write();
            if let Some(expires_at_ms) = state
                .blacklist
                .get(&host)
                .filter(|entry| now_ms >= entry.expires_at_ms)
                .map(|entry| entry.expires_at_ms)
            {
                state.blacklist.remove(&host);
                state.blacklist_order.remove(&(expires_at_ms, host.clone()));
            }
        }

        let bypassed = {
            let state = self.read();
            match state.bypass_index.as_ref() {
                Some(index) => index.matches(&host, port),
                None => state
                    .bypass
                    .iter()
                    .any(|pattern| match_host_pattern(pattern, &host)),
            }
        };
        if bypassed {
            self.stats.bypassed.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        let allowed = !is_sensitive_host(&host)
            && !is_ip_address(&host)
            && self.host_matches_scope_mode(&host, port, sniffed);
        if allowed {
            self.stats.intercepted.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    fn host_matches_scope_mode(&self, host: &str, port: u16, sniffed: bool) -> bool {
        self.read().host_list.as_ref().is_none_or(|list| {
            if sniffed {
                list.matches_sniffed(host, port)
            } else {
                list.matches(host, port)
            }
        })
    }

    pub fn stats(&self) -> FilterStats {
        FilterStats {
            interception_checks: self.stats.interception_checks.load(Ordering::Relaxed),
            intercepted: self.stats.intercepted.load(Ordering::Relaxed),
            bypassed: self.stats.bypassed.load(Ordering::Relaxed),
            blacklist_hits: self.stats.blacklist_hits.load(Ordering::Relaxed),
            failures: self.stats.failures.load(Ordering::Relaxed),
        }
    }

    /// Records a refusal reason such as mTLS or EV without counting it as a
    /// transport failure or triggering the automatic failure threshold.
    pub fn record_rejection_reason(&self, reason: &str) {
        bump_reason(&self.stats.failure_reasons, normalize_reason_key(reason));
    }

    /// Records an HTTP/fallback outcome together with its rule or reason so it
    /// can be inspected without parsing the human-readable log sink.
    pub fn record_outcome(&self, outcome: &str, rule: &str) {
        let outcome = go_trim_space(outcome);
        let rule = go_trim_space(rule);
        let key = if rule.is_empty() {
            outcome.to_string()
        } else {
            format!("{outcome}:{rule}")
        };
        if key.is_empty() {
            return;
        }
        bump_reason(&self.stats.outcomes, key);
    }

    pub fn diagnostics(&self) -> FilterDiagnostics {
        FilterDiagnostics {
            stats: self.stats(),
            failure_reasons: snapshot_counts(&self.stats.failure_reasons),
            blacklist_reasons: snapshot_counts(&self.stats.blacklist_reasons),
            outcomes: snapshot_counts(&self.stats.outcomes),
        }
    }

    pub fn record_failure(&self, host: &str, error: &str, now_ms: i64) -> FailureReport {
        self.stats.failures.fetch_add(1, Ordering::Relaxed);
        let host = normalize(host);
        if host.is_empty() {
            return FailureReport {
                recorded: false,
                blacklisted: false,
                count: 0,
                threshold: FAILURE_THRESHOLD,
                host,
                blacklist: None,
            };
        }

        let lowered = go_lower(error);
        let rejected = CERT_REJECTED_MARKERS
            .iter()
            .any(|marker| lowered.contains(marker));
        let (threshold, reason) = if rejected {
            (CERT_REJECTED_THRESHOLD, "cert_rejected")
        } else {
            (FAILURE_THRESHOLD, "handshake_failure")
        };
        bump_reason(&self.stats.failure_reasons, reason.to_string());

        let count = {
            let mut state = self.write();
            let previous_last = state.failures.get(&host).map(|record| record.last_seen_ms);
            let continuing = previous_last.is_some_and(|last_seen_ms| {
                now_ms.saturating_sub(last_seen_ms) <= FAILURE_WINDOW_MS
            });
            if continuing {
                let previous = previous_last.unwrap_or(now_ms);
                state.failure_order.remove(&(previous, host.clone()));
                let count = {
                    let record = state.failures.get_mut(&host).expect("failure exists");
                    record.count = record.count.saturating_add(1);
                    record.last_seen_ms = now_ms;
                    record.count
                };
                state.failure_order.insert((now_ms, host.clone()));
                count
            } else {
                if let Some(previous) = previous_last {
                    state.failure_order.remove(&(previous, host.clone()));
                    state.failures.remove(&host);
                }
                make_failure_room(&mut state, now_ms);
                state.failures.insert(
                    host.clone(),
                    Failure {
                        count: 1,
                        last_seen_ms: now_ms,
                    },
                );
                state.failure_order.insert((now_ms, host.clone()));
                1
            }
        };

        let (blacklist, blacklisted) = if count >= threshold {
            let reason = format!("{reason} ({count} failures)");
            match self.blacklist(&host, &reason, now_ms) {
                Some(added) => (Some(added), true),
                None => (None, self.is_blacklisted(&host, now_ms)),
            }
        } else {
            (None, false)
        };

        FailureReport {
            recorded: true,
            blacklisted,
            count,
            threshold,
            host,
            blacklist,
        }
    }

    pub fn is_blacklisted(&self, host: &str, now_ms: i64) -> bool {
        let host = normalize(host);
        let state = self.read();
        state
            .blacklist
            .get(&host)
            .is_some_and(|entry| now_ms < entry.expires_at_ms)
    }

    pub fn blacklist(&self, host: &str, reason: &str, now_ms: i64) -> Option<BlacklistReport> {
        let host = normalize(host);
        if host.is_empty() {
            return None;
        }

        let (write_path, entries) = {
            let mut state = self.write();
            let existing_expiry = state.blacklist.get(&host).map(|entry| entry.expires_at_ms);
            if existing_expiry.is_some_and(|expires_at_ms| now_ms < expires_at_ms) {
                return None;
            }
            if let Some(expires_at_ms) = existing_expiry {
                state.blacklist.remove(&host);
                state.blacklist_order.remove(&(expires_at_ms, host.clone()));
            } else {
                make_blacklist_room(&mut state, now_ms);
            }
            let expires_at_ms = now_ms.saturating_add(DEFAULT_BLACKLIST_TTL_MS);
            state.blacklist.insert(
                host.clone(),
                Entry {
                    expires_at_ms,
                    reason: reason.to_string(),
                },
            );
            state.blacklist_order.insert((expires_at_ms, host.clone()));
            let path = state.blacklist_path.clone();
            let entries = path.as_ref().map(|_| snapshot_entries(&state.blacklist));
            (path, entries)
        };
        bump_reason(&self.stats.blacklist_reasons, normalize_reason_key(reason));
        let write_error = write_path.zip(entries).and_then(|(path, entries)| {
            persist_snapshot(self, &path, &entries)
                .err()
                .map(|error| error.to_string())
        });

        Some(BlacklistReport {
            host,
            reason: reason.to_string(),
            ttl_ms: DEFAULT_BLACKLIST_TTL_MS,
            write_error,
        })
    }

    pub fn clear_blacklist(&self) {
        let path = {
            let mut state = self.write();
            state.blacklist.clear();
            state.blacklist_order.clear();
            state.failures.clear();
            state.failure_order.clear();
            state.blacklist_path.clone()
        };
        if let Some(path) = path {
            let _ = persist_snapshot(self, &path, &[]);
        }
    }

    pub fn remove_from_blacklist(&self, host: &str) {
        let host = normalize(host);
        let mut state = self.write();
        if let Some(entry) = state.blacklist.remove(&host) {
            state
                .blacklist_order
                .remove(&(entry.expires_at_ms, host.clone()));
        }
        if let Some(failure) = state.failures.remove(&host) {
            state
                .failure_order
                .remove(&(failure.last_seen_ms, host.clone()));
        }
    }

    pub fn load_persistent(&self, path: &str, now_ms: i64) -> usize {
        let mut loaded = 0;
        let mut rewrite = false;
        if let Ok(bytes) = fs::read(path) {
            let bounded_end = if bytes.len() > MAX_PERSISTED_BYTES {
                rewrite = true;
                bytes[..MAX_PERSISTED_BYTES]
                    .iter()
                    .rposition(|byte| *byte == b'\n')
                    .map_or(0, |index| index + 1)
            } else {
                bytes.len()
            };
            let text = String::from_utf8_lossy(&bytes[..bounded_end]);
            let mut state = self.write();
            for (line_index, raw) in text.split('\n').enumerate() {
                if line_index >= MAX_PERSISTED_LINES {
                    rewrite = true;
                    break;
                }
                let line = go_lower(go_trim_space(raw));
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let parts: Vec<&str> = line.split('|').collect();
                let host = go_trim_space(parts[0]);
                if host.is_empty() {
                    continue;
                }
                let mut expires_at_ms = now_ms.saturating_add(DEFAULT_BLACKLIST_TTL_MS);
                let mut reason = String::from("pinning");
                if let Some(raw_expiry) = parts.get(1) {
                    if let Some(seconds) = parse_go_int(go_trim_space(raw_expiry)) {
                        let expiry = seconds.saturating_mul(1000);
                        if now_ms > expiry {
                            rewrite = true;
                            continue;
                        }
                        expires_at_ms = expiry;
                    }
                }
                if let Some(raw_reason) = parts.get(2) {
                    reason = go_trim_space(raw_reason).to_string();
                }
                let existed = state.blacklist.contains_key(host);
                if let Some(previous) = state.blacklist.remove(host) {
                    state
                        .blacklist_order
                        .remove(&(previous.expires_at_ms, host.to_string()));
                }
                if !existed {
                    make_blacklist_room(&mut state, now_ms);
                }
                state.blacklist.insert(
                    host.to_string(),
                    Entry {
                        expires_at_ms,
                        reason,
                    },
                );
                state
                    .blacklist_order
                    .insert((expires_at_ms, host.to_string()));
                loaded += 1;
            }
        }

        self.write().blacklist_path = Some(PathBuf::from(path));
        if rewrite {
            let entries = snapshot_entries(&self.read().blacklist);
            let _ = persist_snapshot(self, Path::new(path), &entries);
        }
        loaded
    }

    pub fn blacklist_count(&self, now_ms: i64) -> usize {
        let state = self.read();
        state
            .blacklist
            .values()
            .filter(|entry| now_ms < entry.expires_at_ms)
            .count()
    }

    pub fn blacklist_reason(&self, host: &str, now_ms: i64) -> Option<String> {
        let host = normalize(host);
        let state = self.read();
        state
            .blacklist
            .get(&host)
            .filter(|entry| now_ms < entry.expires_at_ms)
            .map(|entry| entry.reason.clone())
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(|error| error.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state
            .write()
            .unwrap_or_else(|error| error.into_inner())
    }
}

fn normalize(host: &str) -> String {
    go_lower(go_trim_space(host)).into_owned()
}

fn bypass_index_entry(rule: &str) -> Option<String> {
    let mut pattern = rule.trim();
    if let Some(rest) = pattern.strip_prefix("@@") {
        pattern = rest;
    }
    if let Some(rest) = pattern.strip_prefix("||") {
        pattern = rest;
    }
    pattern = pattern.trim_end_matches('^').trim();
    if pattern.is_empty() || pattern.contains(':') {
        return None;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if !suffix.contains(['*', '?']) {
            return Some(format!("{suffix}:0,*.{suffix}:0"));
        }
        return Some(format!("{pattern}:0"));
    }
    if pattern.contains(['*', '?']) {
        return Some(format!("{pattern}:0"));
    }
    let clean = pattern.trim_start_matches('.');
    if clean.is_empty() {
        return None;
    }
    Some(format!("{clean}:0,*.{clean}:0"))
}

fn host_without_port(host: &str) -> String {
    let host = normalize(host);
    if let Some(value) = host.strip_prefix('[') {
        return value
            .split_once(']')
            .map_or(host.clone(), |(value, _)| value.to_string());
    }
    if host.matches(':').count() == 1 {
        if let Some((name, port)) = host.rsplit_once(':') {
            if port.parse::<u16>().is_ok() {
                return name.to_string();
            }
        }
    }
    host
}

fn parse_allowed_uid(token: &str) -> Option<i64> {
    let mut value: i64 = 0;
    let mut saw_digit = false;
    for byte in token.trim().bytes() {
        if !byte.is_ascii_digit() {
            continue;
        }
        saw_digit = true;
        value = value.checked_mul(10)?.checked_add(i64::from(byte - b'0'))?;
    }
    (saw_digit && value > 0).then_some(value)
}

fn make_failure_room(state: &mut State, now_ms: i64) {
    while let Some((last_seen_ms, host)) = state.failure_order.first().cloned() {
        if now_ms.saturating_sub(last_seen_ms) <= FAILURE_WINDOW_MS {
            break;
        }
        state.failure_order.remove(&(last_seen_ms, host.clone()));
        if state
            .failures
            .get(&host)
            .is_some_and(|failure| failure.last_seen_ms == last_seen_ms)
        {
            state.failures.remove(&host);
        }
    }
    while state.failures.len() >= MAX_FAILURE_ENTRIES {
        let Some((last_seen_ms, host)) = state.failure_order.pop_first() else {
            break;
        };
        if state
            .failures
            .get(&host)
            .is_some_and(|failure| failure.last_seen_ms == last_seen_ms)
        {
            state.failures.remove(&host);
        }
    }
}

fn make_blacklist_room(state: &mut State, now_ms: i64) {
    while let Some((expires_at_ms, host)) = state.blacklist_order.first().cloned() {
        if now_ms < expires_at_ms {
            break;
        }
        state.blacklist_order.remove(&(expires_at_ms, host.clone()));
        if state
            .blacklist
            .get(&host)
            .is_some_and(|entry| entry.expires_at_ms == expires_at_ms)
        {
            state.blacklist.remove(&host);
        }
    }
    while state.blacklist.len() >= MAX_BLACKLIST_ENTRIES {
        let Some((expires_at_ms, host)) = state.blacklist_order.pop_first() else {
            break;
        };
        if state
            .blacklist
            .get(&host)
            .is_some_and(|entry| entry.expires_at_ms == expires_at_ms)
        {
            state.blacklist.remove(&host);
        }
    }
}

fn bump_reason(map: &std::sync::Mutex<BTreeMap<String, u64>>, key: String) {
    let mut counts = map.lock().unwrap_or_else(|error| error.into_inner());
    if counts.len() >= 1024 && !counts.contains_key(&key) {
        return;
    }
    let entry = counts.entry(key).or_insert(0);
    *entry = entry.saturating_add(1);
}

fn snapshot_counts(map: &std::sync::Mutex<BTreeMap<String, u64>>) -> BTreeMap<String, u64> {
    map.lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone()
}

fn normalize_reason_key(reason: &str) -> String {
    let lower = go_lower(go_trim_space(reason)).into_owned();
    if let Some(index) = lower.rfind(" (") {
        if lower[index..].ends_with(" failures)") {
            return lower[..index].to_string();
        }
    }
    lower
}

fn parse_go_int(text: &str) -> Option<i64> {
    text.parse::<i64>().ok()
}

fn snapshot_entries(entries: &HashMap<String, Entry>) -> Vec<(String, i64, String)> {
    let mut values = entries
        .iter()
        .map(|(host, entry)| (host.clone(), entry.expires_at_ms, entry.reason.clone()))
        .collect::<Vec<_>>();
    values.sort_by(|left, right| left.1.cmp(&right.1).then_with(|| left.0.cmp(&right.0)));
    values.truncate(MAX_PERSISTED_LINES);
    values
}

fn persist_snapshot(
    filter: &Filter,
    path: &Path,
    _entries: &[(String, i64, String)],
) -> std::io::Result<()> {
    let _guard = filter
        .persistence
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    // Re-read under the persistence lock. A caller may have captured its
    // snapshot before another writer, then acquired this lock later; using
    // the latest in-memory state prevents that older snapshot overwriting it.
    let entries = {
        let state = filter.read();
        snapshot_entries(&state.blacklist)
    };
    let mut content = String::new();
    for (host, expires_at_ms, reason) in entries.iter().take(MAX_PERSISTED_LINES) {
        let line = format!("{host}|{}|{reason}\n", expires_at_ms.div_euclid(1000));
        if content.len() + line.len() > MAX_PERSISTED_BYTES {
            break;
        }
        content.push_str(&line);
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension(format!("tmp.{}.{}", std::process::id(), crate_nonce()));
    if let Err(error) = fs::write(&temp, content.as_bytes()) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    let result = match fs::rename(&temp, path) {
        Ok(()) => Ok(()),
        Err(first) if path.exists() => match fs::remove_file(path) {
            Ok(()) => fs::rename(&temp, path).or(Err(first)),
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn crate_nonce() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos())
}

#[cfg(test)]
mod tests;
