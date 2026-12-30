use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::buffer_pool::BufferPool;
use crate::netstack::{Netstack, TcpKey};

pub const MAX_PENDING_WRITE: usize = 1 << 20;

#[cfg(test)]
#[path = "writeback_tests.rs"]
mod tests;

#[derive(Default)]
struct Entry {
    data: Vec<u8>,
    at: usize,
    close_after_pending: bool,
    credit: Option<Arc<Semaphore>>,
}

#[derive(Default)]
pub struct WriteBacklog {
    entries: HashMap<TcpKey, Entry>,
    pool: Option<Arc<BufferPool>>,
}

impl WriteBacklog {
    pub fn with_pool(pool: Arc<BufferPool>) -> Self {
        Self {
            entries: HashMap::new(),
            pool: Some(pool),
        }
    }

    /// Drops every pending write, closing its credit and returning pooled
    /// buffers without losing the configured pool.
    pub fn clear(&mut self) {
        for (_, mut entry) in self.entries.drain() {
            if let Some(credit) = entry.credit.take() {
                credit.close();
            }
            if let Some(pool) = &self.pool {
                pool.release_initialized(std::mem::take(&mut entry.data));
            }
        }
    }

    pub fn enqueue(
        &mut self,
        key: TcpKey,
        data: &[u8],
        credit: Option<Arc<Semaphore>>,
        net: &mut Netstack,
    ) -> bool {
        let pool = self.pool.clone();
        let entry = self.entry_with_credit(key, credit);
        append_data(entry, data);
        flush(&key, entry, net, pool.as_deref());
        entry.data.len() - entry.at > MAX_PENDING_WRITE
    }

    pub(crate) fn enqueue_owned(
        &mut self,
        key: TcpKey,
        data: Vec<u8>,
        credit: Option<Arc<Semaphore>>,
        net: &mut Netstack,
    ) -> bool {
        let pool = self.pool.clone();
        let entry = self.entry_with_credit(key, credit);
        if entry.data.is_empty() && !data.is_empty() {
            entry.data = data;
        } else {
            append_data(entry, &data);
        }
        flush(&key, entry, net, pool.as_deref());
        entry.data.len() - entry.at > MAX_PENDING_WRITE
    }

    fn entry_with_credit(&mut self, key: TcpKey, credit: Option<Arc<Semaphore>>) -> &mut Entry {
        let entry = self.entries.entry(key).or_default();
        if entry.credit.is_none() {
            entry.credit = credit;
        }
        entry
    }

    pub fn close(&mut self, key: TcpKey, net: &mut Netstack) {
        let pool = self.pool.clone();
        let done = match self.entries.get_mut(&key) {
            Some(entry) => {
                entry.close_after_pending = true;
                flush(&key, entry, net, pool.as_deref());
                entry.data.is_empty() && !entry.close_after_pending
            }
            None => {
                net.tcp_close_write_now(&key);
                false
            }
        };
        if done {
            self.forget(&key);
        } else if let Some(entry) = self.entries.get_mut(&key) {
            if let Some(credit) = entry.credit.take() {
                credit.close();
            }
        }
    }

    pub fn flush_all(&mut self, net: &mut Netstack) {
        let pool = self.pool.clone();
        let mut finished = Vec::new();
        for (key, entry) in self.entries.iter_mut() {
            flush(key, entry, net, pool.as_deref());
            if entry.data.is_empty() && !entry.close_after_pending {
                finished.push(*key);
            }
        }
        for key in finished {
            self.forget(&key);
        }
    }

    pub fn forget(&mut self, key: &TcpKey) {
        if let Some(mut entry) = self.entries.remove(key) {
            if let Some(credit) = entry.credit.take() {
                credit.close();
            }
            if let Some(pool) = &self.pool {
                pool.release_initialized(std::mem::take(&mut entry.data));
            }
        }
    }
}

impl Drop for WriteBacklog {
    fn drop(&mut self) {
        for (_, mut entry) in self.entries.drain() {
            if let Some(credit) = entry.credit.take() {
                credit.close();
            }
            if let Some(pool) = &self.pool {
                pool.release_initialized(std::mem::take(&mut entry.data));
            }
        }
    }
}

fn append_data(entry: &mut Entry, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let needed = entry.data.len() + data.len();
    if needed <= entry.data.capacity() {
        entry.data.extend_from_slice(data);
        return;
    }
    let mut grown = Vec::with_capacity(needed);
    grown.extend_from_slice(&entry.data);
    grown.extend_from_slice(data);
    entry.data = grown;
}

fn flush(key: &TcpKey, entry: &mut Entry, net: &mut Netstack, pool: Option<&BufferPool>) {
    let before = entry.at;
    while entry.at < entry.data.len() {
        let now = crate::netstack::now();
        let written = net.tcp_write_now(key, &entry.data[entry.at..], now);
        if written > 0 {
            entry.at += written;
            continue;
        }
        if !net.poll_transmit(now) {
            break;
        }
    }
    let flushed = entry.at - before;
    if flushed > 0 {
        if let Some(credit) = &entry.credit {
            credit.add_permits(flushed);
        }
    }
    if entry.at == entry.data.len() {
        entry.data.clear();
        entry.at = 0;
        if flushed > 0 {
            if let Some(pool) = pool {
                let buffer = std::mem::take(&mut entry.data);
                if !buffer.is_empty() || buffer.capacity() > 0 {
                    pool.release_initialized(buffer);
                }
            }
        }
        entry.credit = None;
        if entry.close_after_pending {
            entry.close_after_pending = false;
            net.tcp_close_write_now(key);
        }
    } else if entry.at >= 64 * 1024 {
        entry.data.drain(..entry.at);
        entry.at = 0;
    }
}
