use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

pub const DEFAULT_TICK_INTERVAL_MS: i64 = 1000;
pub const MAX_TRACKED_UIDS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    pub uid: i32,
    pub tx: u64,
    pub rx: u64,
}

struct Counters {
    tx_delta: AtomicU64,
    rx_delta: AtomicU64,
    tx_total: AtomicU64,
    rx_total: AtomicU64,
    last_seen: AtomicU64,
}

impl Counters {
    fn new() -> Self {
        Self {
            tx_delta: AtomicU64::new(0),
            rx_delta: AtomicU64::new(0),
            tx_total: AtomicU64::new(0),
            rx_total: AtomicU64::new(0),
            last_seen: AtomicU64::new(0),
        }
    }

    fn add(&self, tx: i64, rx: i64) {
        if tx > 0 {
            let bytes = tx as u64;
            self.tx_delta.fetch_add(bytes, Ordering::Relaxed);
            self.tx_total.fetch_add(bytes, Ordering::Relaxed);
        }
        if rx > 0 {
            let bytes = rx as u64;
            self.rx_delta.fetch_add(bytes, Ordering::Relaxed);
            self.rx_total.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn touch(&self, seq: u64) {
        self.last_seen.fetch_max(seq, Ordering::Relaxed);
    }
}

struct State {
    uids: HashMap<i32, Counters>,
    interval_ms: i64,
}

pub struct TrafficTracker {
    state: RwLock<State>,
    clock: AtomicU64,
}

impl TrafficTracker {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(State {
                uids: HashMap::new(),
                interval_ms: DEFAULT_TICK_INTERVAL_MS,
            }),
            clock: AtomicU64::new(0),
        }
    }

    pub fn record(&self, uid: i32, tx: i64, rx: i64) {
        if uid <= 0 || (tx <= 0 && rx <= 0) {
            return;
        }
        let seq = self.clock.fetch_add(1, Ordering::Relaxed);
        {
            let state = self.read();
            if let Some(counters) = state.uids.get(&uid) {
                counters.add(tx, rx);
                counters.touch(seq);
                return;
            }
        }
        let mut state = self.write();
        if let Some(counters) = state.uids.get(&uid) {
            counters.add(tx, rx);
            counters.touch(seq);
            return;
        }
        if state.uids.len() >= MAX_TRACKED_UIDS {
            let oldest = state
                .uids
                .iter()
                .map(|(uid, counters)| (counters.last_seen.load(Ordering::Relaxed), *uid))
                .min();
            if let Some((_, oldest)) = oldest {
                state.uids.remove(&oldest);
            }
        }
        let counters = state.uids.entry(uid).or_insert_with(Counters::new);
        counters.add(tx, rx);
        counters.touch(seq);
    }

    pub fn tick(&self) -> Vec<Delta> {
        let state = self.read();
        if state.uids.is_empty() {
            return Vec::new();
        }
        let mut deltas = Vec::new();
        for (uid, counters) in state.uids.iter() {
            let tx = counters.tx_delta.swap(0, Ordering::Relaxed);
            let rx = counters.rx_delta.swap(0, Ordering::Relaxed);
            if tx > 0 || rx > 0 {
                deltas.push(Delta { uid: *uid, tx, rx });
            }
        }
        deltas
    }

    pub fn set_interval_ms(&self, interval_ms: i64) {
        if interval_ms <= 0 {
            return;
        }
        self.write().interval_ms = interval_ms;
    }

    pub fn interval_ms(&self) -> i64 {
        self.read().interval_ms
    }

    pub fn unique_uids(&self) -> u32 {
        u32::try_from(self.read().uids.len()).unwrap_or(u32::MAX)
    }

    pub fn totals(&self, uid: i32) -> Option<(u64, u64)> {
        self.read().uids.get(&uid).map(|counters| {
            (
                counters.tx_total.load(Ordering::Relaxed),
                counters.rx_total.load(Ordering::Relaxed),
            )
        })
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

impl Default for TrafficTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
