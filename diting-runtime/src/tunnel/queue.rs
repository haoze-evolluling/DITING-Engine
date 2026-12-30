use std::collections::VecDeque;
use std::sync::atomic::{self, AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use smoltcp::wire::IpEndpoint;
use tokio::sync::Semaphore;

use crate::netstack::TcpKey;
use crate::tunnel::ring::BoundedRing;

const COMMAND_HIGH_WATER: usize = 16 * 1024;
const COMMAND_OVERFLOW_LIMIT: usize = 4 * 1024;
const CONTROL_OVERFLOW_LIMIT: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub key: TcpKey,
    pub generation: u64,
}

impl FlowKey {
    pub fn new(key: TcpKey, generation: u64) -> Self {
        Self { key, generation }
    }
}

#[derive(Debug)]
pub enum Event {
    Packet(Vec<u8>),
    Write(FlowKey, Vec<u8>, Option<Arc<Semaphore>>),
    CloseWrite(FlowKey),
    Abort(FlowKey),
    AbortAll,
    Datagram {
        local: IpEndpoint,
        peer: IpEndpoint,
        payload: Vec<u8>,
    },
    UdpExpire {
        key: TcpKey,
        generation: u64,
    },
}

impl Event {
    fn is_control(&self) -> bool {
        matches!(
            self,
            Event::CloseWrite(_) | Event::Abort(_) | Event::AbortAll | Event::UdpExpire { .. }
        )
    }
}

enum ControlPush {
    Pushed,
    Coalesced,
    Full(Event),
}

#[derive(Default)]
struct Overflow {
    events: VecDeque<Event>,
    data_len: usize,
    control_len: usize,
}

impl Overflow {
    fn push_data(&mut self, event: Event) {
        self.events.push_back(event);
        self.data_len += 1;
    }

    fn push_control(&mut self, event: Event) -> ControlPush {
        if matches!(&event, Event::AbortAll)
            && self
                .events
                .iter()
                .any(|existing| matches!(existing, Event::AbortAll))
        {
            return ControlPush::Coalesced;
        }
        if let Event::CloseWrite(flow) = &event {
            if self
                .events
                .iter()
                .any(|existing| matches!(existing, Event::CloseWrite(queued) if queued == flow))
            {
                return ControlPush::Coalesced;
            }
        }
        if let Event::Abort(flow) = &event {
            if self
                .events
                .iter()
                .any(|existing| matches!(existing, Event::Abort(queued) if queued == flow))
            {
                return ControlPush::Coalesced;
            }
        }
        if let Event::UdpExpire { key, generation } = &event {
            let generation = *generation;
            let mut found = false;
            for existing in self.events.iter_mut() {
                if let Event::UdpExpire {
                    key: queued_key,
                    generation: queued_generation,
                } = existing
                {
                    if queued_key == key {
                        found = true;
                        if generation > *queued_generation {
                            *queued_generation = generation;
                        }
                    }
                }
            }
            if found {
                return ControlPush::Coalesced;
            }
        }
        if self.control_len >= CONTROL_OVERFLOW_LIMIT {
            return ControlPush::Full(event);
        }
        self.events.push_back(event);
        self.control_len += 1;
        ControlPush::Pushed
    }

    fn pop_front(&mut self) -> Option<Event> {
        let event = self.events.pop_front()?;
        if event.is_control() {
            self.control_len -= 1;
        } else {
            self.data_len -= 1;
        }
        Some(event)
    }
}

pub struct Events {
    packets: BoundedRing<Vec<u8>>,
    commands: BoundedRing<Event>,
    overflow: Mutex<Overflow>,
    overflow_len: AtomicUsize,
    prefer_packet: AtomicBool,
    dropped: AtomicU64,
    datagram_dropped: AtomicU64,
    command_dropped: AtomicU64,
    command_aborts: AtomicU64,
    closed: AtomicBool,
    sleeping: AtomicBool,
    wait_lock: Mutex<()>,
    wait_cv: Condvar,
}

impl Events {
    pub fn new(capacity: usize) -> Self {
        Self {
            packets: BoundedRing::new(capacity),
            commands: BoundedRing::new(COMMAND_HIGH_WATER),
            overflow: Mutex::new(Overflow::default()),
            overflow_len: AtomicUsize::new(0),
            prefer_packet: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
            datagram_dropped: AtomicU64::new(0),
            command_dropped: AtomicU64::new(0),
            command_aborts: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            sleeping: AtomicBool::new(false),
            wait_lock: Mutex::new(()),
            wait_cv: Condvar::new(),
        }
    }

    pub fn push_packet(&self, packet: Vec<u8>) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if self.packets.try_push(packet).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.wake();
    }

    pub fn push_command(&self, event: Event) {
        let _ = self.try_push_command(event);
    }

    /// Enqueues a command unless the bounded overflow buffer is exhausted.
    /// Control events use a separate overflow budget and are coalesced, so
    /// half-close/abort/expiry notifications are not lost under data pressure.
    /// Returns `false` when the event was rejected so callers holding credit
    /// can fail their flow instead of silently dropping bytes.
    pub fn try_push_command(&self, event: Event) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        if matches!(event, Event::Datagram { .. }) && self.len() >= COMMAND_HIGH_WATER {
            self.datagram_dropped.fetch_add(1, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if let Err(event) = self.commands.try_push(event) {
            if matches!(event, Event::Datagram { .. }) {
                self.datagram_dropped.fetch_add(1, Ordering::Relaxed);
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let mut overflow = self
                .overflow
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let pushed = if event.is_control() {
                match overflow.push_control(event) {
                    ControlPush::Pushed => true,
                    ControlPush::Coalesced => false,
                    ControlPush::Full(event) => {
                        drop(overflow);
                        self.reject_overflow_event(event);
                        return false;
                    }
                }
            } else if overflow.data_len >= COMMAND_OVERFLOW_LIMIT {
                drop(overflow);
                self.reject_overflow_event(event);
                return false;
            } else {
                overflow.push_data(event);
                true
            };
            drop(overflow);
            if pushed {
                self.overflow_len.fetch_add(1, Ordering::Release);
            }
        }
        self.wake();
        true
    }

    fn reject_overflow_event(&self, event: Event) {
        self.command_dropped.fetch_add(1, Ordering::Relaxed);
        match event {
            Event::Write(_, _, Some(credit)) => {
                credit.close();
                self.command_aborts.fetch_add(1, Ordering::Relaxed);
            }
            Event::Write(_, _, None) | Event::CloseWrite(_) | Event::Abort(_) => {
                self.command_aborts.fetch_add(1, Ordering::Relaxed);
            }
            Event::Datagram { .. } => {
                self.datagram_dropped.fetch_add(1, Ordering::Relaxed);
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Event::Packet(_) | Event::AbortAll | Event::UdpExpire { .. } => {}
        }
    }

    pub fn pop(&self, timeout: Duration) -> Option<Event> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        if let Some(event) = self.try_pop() {
            return Some(event);
        }
        if timeout.is_zero() {
            return None;
        }

        let guard = self
            .wait_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.sleeping.store(true, Ordering::SeqCst);
        if self.closed.load(Ordering::Acquire) {
            self.sleeping.store(false, Ordering::Relaxed);
            return None;
        }
        if let Some(event) = self.try_pop() {
            self.sleeping.store(false, Ordering::Relaxed);
            return Some(event);
        }
        let (_guard, _) = self
            .wait_cv
            .wait_timeout(guard, timeout)
            .unwrap_or_else(|error| error.into_inner());
        self.sleeping.store(false, Ordering::Relaxed);
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.try_pop()
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _guard = self
            .wait_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.wait_cv.notify_all();
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn datagram_dropped(&self) -> u64 {
        self.datagram_dropped.load(Ordering::Relaxed)
    }

    pub fn command_dropped(&self) -> u64 {
        self.command_dropped.load(Ordering::Relaxed)
    }

    pub fn command_aborts(&self) -> u64 {
        self.command_aborts.load(Ordering::Relaxed)
    }

    pub fn overflow_limit(&self) -> usize {
        COMMAND_OVERFLOW_LIMIT
    }

    pub fn len(&self) -> usize {
        self.packets.len() + self.commands.len() + self.overflow_len.load(Ordering::Acquire)
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
            && self.commands.is_empty()
            && self.overflow_len.load(Ordering::Acquire) == 0
    }

    fn try_pop(&self) -> Option<Event> {
        let packet_first = self.prefer_packet.fetch_xor(true, Ordering::Relaxed);
        if packet_first {
            self.packets
                .try_pop()
                .map(Event::Packet)
                .or_else(|| self.try_pop_command())
        } else {
            self.try_pop_command()
                .or_else(|| self.packets.try_pop().map(Event::Packet))
        }
    }

    fn try_pop_command(&self) -> Option<Event> {
        if let Some(event) = self.commands.try_pop() {
            return Some(event);
        }
        if self.overflow_len.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut overflow = self
            .overflow
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let event = overflow.pop_front()?;
        self.overflow_len.fetch_sub(1, Ordering::Release);
        Some(event)
    }

    #[inline]
    fn wake(&self) {
        atomic::fence(Ordering::SeqCst);
        if self.sleeping.load(Ordering::Relaxed) {
            let _guard = self
                .wait_lock
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            self.wait_cv.notify_one();
        }
    }
}

pub struct Egress {
    packets: BoundedRing<Vec<u8>>,
    dropped: AtomicU64,
    closed: AtomicBool,
    sleeping: AtomicBool,
    wait_lock: Mutex<()>,
    wait_cv: Condvar,
}

impl Egress {
    pub fn new(capacity: usize) -> Self {
        Self {
            packets: BoundedRing::new(capacity),
            dropped: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            sleeping: AtomicBool::new(false),
            wait_lock: Mutex::new(()),
            wait_cv: Condvar::new(),
        }
    }

    pub fn push(&self, packet: Vec<u8>) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if self.packets.try_push(packet).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.wake();
    }

    pub fn pop(&self, timeout: Duration) -> Option<Vec<u8>> {
        if let Some(packet) = self.packets.try_pop() {
            return Some(packet);
        }
        if self.closed.load(Ordering::Acquire) || timeout.is_zero() {
            return self.packets.try_pop();
        }

        let guard = self
            .wait_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.sleeping.store(true, Ordering::SeqCst);
        if let Some(packet) = self.packets.try_pop() {
            self.sleeping.store(false, Ordering::Relaxed);
            return Some(packet);
        }
        if self.closed.load(Ordering::Acquire) {
            self.sleeping.store(false, Ordering::Relaxed);
            return None;
        }
        let (_guard, _) = self
            .wait_cv
            .wait_timeout(guard, timeout)
            .unwrap_or_else(|error| error.into_inner());
        self.sleeping.store(false, Ordering::Relaxed);
        self.packets.try_pop()
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _guard = self
            .wait_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.wait_cv.notify_all();
    }

    pub(crate) fn wait(&self) -> Option<Vec<u8>> {
        loop {
            if let Some(packet) = self.packets.try_pop() {
                return Some(packet);
            }
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            let guard = self
                .wait_lock
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            self.sleeping.store(true, Ordering::SeqCst);
            if let Some(packet) = self.packets.try_pop() {
                self.sleeping.store(false, Ordering::Relaxed);
                return Some(packet);
            }
            if self.closed.load(Ordering::Acquire) {
                self.sleeping.store(false, Ordering::Relaxed);
                return None;
            }
            let _guard = self
                .wait_cv
                .wait(guard)
                .unwrap_or_else(|error| error.into_inner());
            self.sleeping.store(false, Ordering::Relaxed);
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn len(&self) -> usize {
        self.packets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    #[inline]
    fn wake(&self) {
        atomic::fence(Ordering::SeqCst);
        if self.sleeping.load(Ordering::Relaxed) {
            let _guard = self
                .wait_lock
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            self.wait_cv.notify_one();
        }
    }
}

#[cfg(test)]
#[path = "queue_wait_tests.rs"]
mod wait_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_ingress_queue_drops_packets_instead_of_blocking() {
        let events = Events::new(2);
        events.push_packet(vec![1]);
        events.push_packet(vec![2]);
        events.push_packet(vec![3]);
        assert_eq!(events.dropped(), 1);
        assert_eq!(events.len(), 2);
        let key = FlowKey::new(
            TcpKey::new(
                "10.0.0.1:53".parse().expect("local"),
                "10.0.0.2:1234".parse().expect("remote"),
            ),
            1,
        );
        events.push_command(Event::Abort(key));
        assert_eq!(events.len(), 3);
    }

    #[test]
    fn command_overflow_is_bounded_and_rejected_writes_are_aborted() {
        let events = Events::new(2);
        let key = FlowKey::new(
            TcpKey::new(
                "10.0.0.1:53".parse().expect("local"),
                "10.0.0.2:1234".parse().expect("remote"),
            ),
            1,
        );
        let total = COMMAND_HIGH_WATER + COMMAND_OVERFLOW_LIMIT;
        for _ in 0..total {
            assert!(events.try_push_command(Event::Write(key, Vec::new(), None)));
        }
        assert_eq!(events.len(), total);
        let credit = Arc::new(Semaphore::new(1));
        assert!(!events.try_push_command(Event::Write(key, vec![1, 2], Some(Arc::clone(&credit)))));
        assert_eq!(events.len(), total, "overflow never grows past its bound");
        assert_eq!(events.command_dropped(), 1);
        assert_eq!(events.command_aborts(), 1);
        assert!(credit.is_closed(), "the rejected writer is released");
        assert!(events.try_push_command(Event::Abort(key)));
        assert_eq!(events.len(), total + 1);
        assert!(!events.try_push_command(Event::Write(key, vec![3], None)));
        assert_eq!(events.command_dropped(), 2);
    }

    #[test]
    fn control_events_survive_a_full_data_overflow() {
        let events = Events::new(2);
        let key = FlowKey::new(
            TcpKey::new(
                "10.0.0.1:53".parse().expect("local"),
                "10.0.0.2:1234".parse().expect("remote"),
            ),
            1,
        );
        let total = COMMAND_HIGH_WATER + COMMAND_OVERFLOW_LIMIT;
        for _ in 0..total {
            assert!(events.try_push_command(Event::Write(key, Vec::new(), None)));
        }
        assert!(!events.try_push_command(Event::Write(key, Vec::new(), None)));
        assert_eq!(events.command_dropped(), 1);

        assert!(events.try_push_command(Event::CloseWrite(key)));
        assert!(events.try_push_command(Event::Abort(key)));
        assert!(events.try_push_command(Event::AbortAll));
        assert!(events.try_push_command(Event::UdpExpire {
            key: key.key,
            generation: 9,
        }));
        assert_eq!(events.command_dropped(), 1, "control events are accepted");

        for _ in 0..total {
            assert!(matches!(
                events.pop(Duration::ZERO),
                Some(Event::Write(_, _, None))
            ));
        }
        assert!(matches!(
            events.pop(Duration::ZERO),
            Some(Event::CloseWrite(queued)) if queued == key
        ));
        assert!(matches!(
            events.pop(Duration::ZERO),
            Some(Event::Abort(queued)) if queued == key
        ));
        assert!(matches!(events.pop(Duration::ZERO), Some(Event::AbortAll)));
        assert!(matches!(
            events.pop(Duration::ZERO),
            Some(Event::UdpExpire { generation: 9, .. })
        ));
        assert!(events.pop(Duration::ZERO).is_none());
    }

    #[test]
    fn overflow_control_events_are_coalesced() {
        let events = Events::new(2);
        let key = FlowKey::new(
            TcpKey::new(
                "10.0.0.1:53".parse().expect("local"),
                "10.0.0.2:1234".parse().expect("remote"),
            ),
            1,
        );
        let other = FlowKey::new(key.key, 2);
        for _ in 0..COMMAND_HIGH_WATER {
            assert!(events.try_push_command(Event::Write(key, Vec::new(), None)));
        }
        assert!(events.try_push_command(Event::CloseWrite(key)));
        assert!(events.try_push_command(Event::CloseWrite(key)));
        assert!(events.try_push_command(Event::CloseWrite(other)));
        assert!(events.try_push_command(Event::Abort(key)));
        assert!(events.try_push_command(Event::Abort(key)));
        assert!(events.try_push_command(Event::AbortAll));
        assert!(events.try_push_command(Event::AbortAll));
        assert!(events.try_push_command(Event::UdpExpire {
            key: key.key,
            generation: 3,
        }));
        assert!(events.try_push_command(Event::UdpExpire {
            key: key.key,
            generation: 5,
        }));
        assert_eq!(events.len(), COMMAND_HIGH_WATER + 5);

        for _ in 0..COMMAND_HIGH_WATER {
            assert!(matches!(
                events.pop(Duration::ZERO),
                Some(Event::Write(_, _, None))
            ));
        }
        let mut tail = Vec::new();
        while let Some(event) = events.pop(Duration::ZERO) {
            tail.push(event);
        }
        assert_eq!(tail.len(), 5);
        assert!(matches!(tail[0], Event::CloseWrite(queued) if queued == key));
        assert!(matches!(tail[1], Event::CloseWrite(queued) if queued == other));
        assert!(matches!(tail[2], Event::Abort(queued) if queued == key));
        assert!(matches!(tail[3], Event::AbortAll));
        assert!(matches!(tail[4], Event::UdpExpire { generation: 5, .. }));
    }

    #[test]
    fn datagram_drops_are_counted_separately() {
        let events = Events::new(2);
        let key = FlowKey::new(
            TcpKey::new(
                "10.0.0.1:53".parse().expect("local"),
                "10.0.0.2:1234".parse().expect("remote"),
            ),
            1,
        );
        for _ in 0..COMMAND_HIGH_WATER {
            assert!(events.try_push_command(Event::Write(key, Vec::new(), None)));
        }
        let datagram = Event::Datagram {
            local: "10.0.0.1:53".parse().expect("local"),
            peer: "10.0.0.2:1234".parse().expect("remote"),
            payload: vec![1, 2, 3],
        };
        assert!(!events.try_push_command(datagram));
        assert_eq!(events.datagram_dropped(), 1);
        assert_eq!(events.dropped(), 1);
    }

    #[test]
    fn a_full_egress_queue_drops_packets_instead_of_blocking_the_stack() {
        let egress = Egress::new(1);
        egress.push(vec![1]);
        egress.push(vec![2]);
        assert_eq!(egress.dropped(), 1);
        assert_eq!(egress.pop(Duration::ZERO), Some(vec![1]));
        assert_eq!(egress.pop(Duration::ZERO), None);
    }

    #[test]
    fn closing_wakes_a_waiting_consumer() {
        let events = std::sync::Arc::new(Events::new(4));
        let started = std::time::Instant::now();
        let closer = std::sync::Arc::clone(&events);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            closer.close();
        });
        assert!(events.pop(Duration::from_secs(2)).is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn egress_wake_elision_never_misses_a_wakeup() {
        let total = 2_000usize;
        let egress = Arc::new(Egress::new(total));
        let producer = Arc::clone(&egress);
        let handle = std::thread::spawn(move || {
            for i in 0..total {
                producer.push((i as u32).to_le_bytes().to_vec());
                if i % 64 == 0 {
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
        });
        let mut received = 0usize;
        while received < total {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            let packet = loop {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                assert!(!remaining.is_zero(), "producer must wake consumer");
                if let Some(packet) = egress.pop(remaining) {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "wake must not time out"
                    );
                    break packet;
                }
            };
            let value = u32::from_le_bytes(packet.try_into().unwrap()) as usize;
            assert_eq!(value, received);
            received += 1;
        }
        handle.join().unwrap();
        assert_eq!(egress.dropped(), 0);
        assert!(egress.is_empty());
    }
}
