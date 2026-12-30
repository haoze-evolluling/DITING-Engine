mod tcp;
mod udp;

use std::collections::{BTreeMap, VecDeque};

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, IpVersion, Ipv4Packet, Ipv6Packet,
    TcpPacket, TcpRepr, UdpPacket,
};

use crate::buffer_pool::BufferPool;
use crate::netstack::device::IpDevice;
use crate::netstack::flow::{Stats, TcpFlow, TcpKey, UdpBinding, UdpDatagram};

pub use udp::UdpSendError;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub mtu: usize,
    pub max_tcp_flows: usize,
    pub max_udp_bindings: usize,
    pub tcp_rx_bytes: usize,
    pub tcp_tx_bytes: usize,
    pub udp_rx_bytes: usize,
    pub udp_tx_bytes: usize,
    pub flow_buffer_bytes: usize,
    pub udp_slots: usize,
    pub tcp_idle: Duration,
    pub udp_idle: Duration,
    pub keepalive: Option<Duration>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            mtu: 1400,
            max_tcp_flows: 2048,
            max_udp_bindings: 2048,
            tcp_rx_bytes: 64 * 1024,
            tcp_tx_bytes: 32 * 1024,
            udp_rx_bytes: 4096,
            udp_tx_bytes: 4096,
            flow_buffer_bytes: 128 * 1024,
            udp_slots: 32,
            tcp_idle: Duration::from_secs(300),
            udp_idle: Duration::from_secs(60),
            keepalive: Some(Duration::from_secs(28)),
        }
    }
}

pub struct Netstack {
    device: IpDevice,
    iface: Interface,
    pub(super) sockets: SocketSet<'static>,
    pub(super) limits: Limits,
    pub(super) tcp: BTreeMap<TcpKey, TcpFlow>,
    pub(super) udp: BTreeMap<(IpAddress, u16), UdpBinding>,
    pub(super) tcp_ready: VecDeque<TcpKey>,
    pub(super) udp_ready: VecDeque<(IpAddress, u16)>,
    pub(super) datagrams: VecDeque<UdpDatagram>,
    pub(super) opened: VecDeque<TcpKey>,
    pub(super) expire_scratch: Vec<TcpKey>,
    pub(super) next_expire: Option<Instant>,
    pub(super) stats: Stats,
    pub(super) buffers: std::sync::Arc<BufferPool>,
    pub(super) socket_pool: Vec<smoltcp::socket::tcp::Socket<'static>>,
}

impl Netstack {
    pub fn new(limits: Limits) -> Self {
        Self::with_pool(limits, std::sync::Arc::new(BufferPool::new()))
    }

    pub fn with_pool(limits: Limits, buffers: std::sync::Arc<BufferPool>) -> Self {
        let mut device = IpDevice::new(limits.mtu);
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            Instant::ZERO,
        );
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::v4(0, 0, 0, 0), 0))
                .expect("the address list has room for two entries");
            addrs
                .push(IpCidr::new(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 0), 0))
                .expect("the address list has room for two entries");
        });

        Self {
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            limits,
            tcp: BTreeMap::new(),
            udp: BTreeMap::new(),
            tcp_ready: VecDeque::new(),
            udp_ready: VecDeque::new(),
            datagrams: VecDeque::new(),
            opened: VecDeque::new(),
            expire_scratch: Vec::new(),
            next_expire: None,
            stats: Stats::default(),
            buffers,
            socket_pool: Vec::new(),
        }
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn mtu(&self) -> usize {
        self.limits.mtu
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn any_ip(&self) -> bool {
        self.iface.any_ip()
    }

    pub fn ingress(&mut self, packet: Vec<u8>, now: Instant) {
        self.stats.packets_in += 1;
        self.stats.bytes_in += packet.len() as u64;

        let malformed = match IpVersion::of_packet(&packet) {
            Ok(IpVersion::Ipv4) => match Ipv4Packet::new_checked(&packet) {
                Ok(ipv4) => {
                    let src = IpAddress::Ipv4(ipv4.src_addr());
                    let dst = IpAddress::Ipv4(ipv4.dst_addr());
                    self.dispatch(src, dst, ipv4.next_header(), ipv4.payload(), now);
                    false
                }
                Err(_) => true,
            },
            Ok(IpVersion::Ipv6) => match Ipv6Packet::new_checked(&packet) {
                Ok(ipv6) => {
                    let src = IpAddress::Ipv6(ipv6.src_addr());
                    let dst = IpAddress::Ipv6(ipv6.dst_addr());
                    self.dispatch(src, dst, ipv6.next_header(), ipv6.payload(), now);
                    false
                }
                Err(_) => true,
            },
            Err(_) => true,
        };

        if malformed {
            self.stats.malformed += 1;
            return;
        }

        self.device.push_rx(packet);
    }

    pub fn poll(&mut self, now: Instant) {
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.collect();
    }

    pub fn poll_transmit(&mut self, now: Instant) -> bool {
        let before = self.device.pending_tx();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.collect();
        self.device.pending_tx() > before
    }

    pub fn take_egress(&mut self) -> Option<Vec<u8>> {
        let packet = self.device.tx_pop()?;
        self.stats.packets_out += 1;
        self.stats.bytes_out += packet.len() as u64;
        Some(packet)
    }

    pub fn poll_delay(&mut self, now: Instant) -> Option<Duration> {
        self.iface.poll_delay(now, &self.sockets)
    }

    fn dispatch(
        &mut self,
        src: IpAddress,
        dst: IpAddress,
        protocol: IpProtocol,
        payload: &[u8],
        now: Instant,
    ) {
        match protocol {
            IpProtocol::Tcp => {
                let Ok(packet) = TcpPacket::new_checked(payload) else {
                    self.stats.malformed += 1;
                    return;
                };
                let src_port = packet.src_port();
                let dst_port = packet.dst_port();
                if src_port == 0 || dst_port == 0 || !packet.verify_checksum(&src, &dst) {
                    self.stats.malformed += 1;
                    return;
                }
                let syn = packet.syn();
                let fin = packet.fin();
                let rst = packet.rst();
                let psh = packet.psh();
                let valid_control = match (syn, fin, rst, psh) {
                    (false, false, false, _)
                    | (true, false, false, _)
                    | (false, true, false, _)
                    | (false, false, true, _) => true,
                    _ => false,
                };
                if !valid_control {
                    self.stats.malformed += 1;
                    return;
                }

                let local = IpEndpoint::new(dst, dst_port);
                let remote = IpEndpoint::new(src, src_port);
                let key = TcpKey::new(local, remote);

                let enqueue = match self.tcp.get_mut(&key) {
                    Some(flow) => {
                        flow.last_active = now;
                        flow.dirty = true;
                        !std::mem::replace(&mut flow.queued, true)
                    }
                    None => {
                        if syn && !packet.ack() {
                            if TcpRepr::parse(&packet, &src, &dst, &ChecksumCapabilities::ignored())
                                .is_err()
                            {
                                self.stats.malformed += 1;
                                return;
                            }
                            self.open_tcp(key, now);
                        }
                        false
                    }
                };
                if enqueue {
                    self.tcp_ready.push_back(key);
                }
            }
            IpProtocol::Udp => {
                let Ok(packet) = UdpPacket::new_checked(payload) else {
                    self.stats.malformed += 1;
                    return;
                };
                let dst_port = packet.dst_port();
                if dst_port == 0 {
                    self.stats.malformed += 1;
                    return;
                }
                let checksum_ok = if packet.checksum() == 0 {
                    matches!((src, dst), (IpAddress::Ipv4(_), IpAddress::Ipv4(_)))
                } else {
                    packet.verify_checksum(&src, &dst)
                };
                if !checksum_ok {
                    self.stats.malformed += 1;
                    return;
                }
                self.ensure_udp(dst, dst_port, now);
            }
            _ => {}
        }
    }

    fn collect(&mut self) {
        self.collect_tcp();
        self.collect_udp();
    }
}
