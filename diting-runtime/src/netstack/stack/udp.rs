use smoltcp::socket::udp;
use smoltcp::time::Instant;
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};

use crate::netstack::flow::{UdpBinding, UdpDatagram};

use super::Netstack;

#[cfg(test)]
#[path = "udp_send_tests.rs"]
mod send_tests;

type UdpKey = (IpAddress, u16);

impl Netstack {
    pub fn udp_binding_count(&self) -> usize {
        self.udp.len()
    }

    pub fn udp_take(&mut self) -> Option<UdpDatagram> {
        self.datagrams.pop_front()
    }

    pub fn udp_send_now(
        &mut self,
        local: IpEndpoint,
        peer: IpEndpoint,
        payload: &[u8],
    ) -> Result<(), UdpSendError> {
        let Some(binding) = self.udp.get_mut(&(local.addr, local.port)) else {
            return Err(UdpSendError::NotBound);
        };
        let handle = binding.handle;
        let socket = self.sockets.get_mut::<udp::Socket>(handle);
        let metadata = udp::UdpMetadata {
            endpoint: peer,
            local_address: Some(local.addr),
            meta: Default::default(),
        };
        socket
            .send_slice(payload, metadata)
            .map_err(|_| UdpSendError::Full)?;
        binding.tx_bytes += payload.len() as u64;
        self.stats.udp_datagrams_out += 1;
        Ok(())
    }

    pub(super) fn ensure_udp(&mut self, local: IpAddress, port: u16, now: Instant) {
        let key = (local, port);
        if let Some(binding) = self.udp.get_mut(&key) {
            binding.last_active = now;
            if !binding.queued {
                binding.queued = true;
                self.udp_ready.push_back(key);
            }
            return;
        }
        if self.limits.max_udp_bindings == 0 {
            self.stats.udp_rejected += 1;
            return;
        }
        if self.udp.len() >= self.limits.max_udp_bindings {
            self.expire_idle_udp(now);
        }
        if self.udp.len() >= self.limits.max_udp_bindings {
            self.stats.udp_rejected += 1;
            return;
        }

        let mut socket = udp::Socket::new(
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; self.limits.udp_slots],
                vec![0u8; self.limits.udp_rx_bytes],
            ),
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; self.limits.udp_slots],
                vec![0u8; self.limits.udp_tx_bytes],
            ),
        );
        let endpoint = IpListenEndpoint {
            addr: Some(local),
            port,
        };
        if socket.bind(endpoint).is_err() {
            self.stats.udp_rejected += 1;
            return;
        }

        let handle = self.sockets.add(socket);
        self.udp.insert(
            key,
            UdpBinding {
                handle,
                local,
                port,
                last_active: now,
                rx_bytes: 0,
                tx_bytes: 0,
                queued: true,
            },
        );
        self.udp_ready.push_back(key);
        self.stats.udp_bound += 1;
    }

    fn remove_udp(&mut self, key: UdpKey) {
        if let Some(binding) = self.udp.remove(&key) {
            self.sockets.remove(binding.handle);
        }
    }

    pub(super) fn expire_idle_udp(&mut self, now: Instant) {
        let idle = self.limits.udp_idle;
        let expired: Vec<UdpKey> = self
            .udp
            .iter()
            .filter(|(_, binding)| now - binding.last_active >= idle)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.remove_udp(key);
        }
    }

    pub(super) fn collect_udp(&mut self) {
        let mut pending = std::mem::take(&mut self.udp_ready);
        let sockets = &mut self.sockets;
        let datagrams = &mut self.datagrams;
        let udp = &mut self.udp;
        let stats = &mut self.stats;

        while let Some(key) = pending.pop_front() {
            let Some(binding) = udp.get_mut(&key) else {
                continue;
            };
            if !binding.queued {
                continue;
            }
            binding.queued = false;
            let local = binding.local;
            let port = binding.port;
            let socket = sockets.get_mut::<udp::Socket>(binding.handle);
            while let Ok((payload, metadata)) = socket.recv() {
                let local_address = metadata.local_address.unwrap_or(local);
                datagrams.push_back(UdpDatagram {
                    local: IpEndpoint::new(local_address, port),
                    peer: metadata.endpoint,
                    payload: payload.to_vec(),
                });
                binding.rx_bytes += payload.len() as u64;
                stats.udp_datagrams_in += 1;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpSendError {
    NotBound,
    Full,
}

impl core::fmt::Display for UdpSendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotBound => f.write_str("udp port not bound"),
            Self::Full => f.write_str("udp send buffer full"),
        }
    }
}
