use super::*;
use crate::netstack::Limits;
use smoltcp::time::Instant;

fn original_send(
    net: &mut Netstack,
    local: IpEndpoint,
    peer: IpEndpoint,
    payload: &[u8],
) -> Result<(), UdpSendError> {
    let key = (local.addr, local.port);
    let Some(binding) = net.udp.get(&key) else {
        return Err(UdpSendError::NotBound);
    };
    let socket = net.sockets.get_mut::<udp::Socket>(binding.handle);
    let metadata = udp::UdpMetadata {
        endpoint: peer,
        local_address: Some(local.addr),
        meta: Default::default(),
    };
    socket
        .send_slice(payload, metadata)
        .map_err(|_| UdpSendError::Full)?;
    if let Some(binding) = net.udp.get_mut(&key) {
        binding.tx_bytes += payload.len() as u64;
    }
    net.stats.udp_datagrams_out += 1;
    Ok(())
}

fn assert_state(actual: &Netstack, reference: &Netstack) {
    assert_eq!(actual.stats(), reference.stats());
    assert_eq!(actual.udp.len(), reference.udp.len());
    for (key, binding) in &actual.udp {
        let expected = &reference.udp[key];
        assert_eq!(binding.tx_bytes, expected.tx_bytes);
        assert_eq!(binding.rx_bytes, expected.rx_bytes);
    }
}

fn ensure_pair(net: &mut Netstack, port: u16, now: Instant) {
    for local in ["8.8.8.8", "[2001:db8::1]"] {
        let endpoint: IpEndpoint = format!("{local}:{port}").parse().unwrap();
        net.ensure_udp(endpoint.addr, port, now);
    }
}

#[test]
fn ipv4_and_ipv6_replies_match_original_bytes_and_counters() {
    let mut actual = Netstack::new(Limits::default());
    let mut reference = Netstack::new(Limits::default());
    for port in [53, 123, 443, 9999] {
        ensure_pair(&mut actual, port, Instant::ZERO);
        ensure_pair(&mut reference, port, Instant::ZERO);
    }
    let mut emitted = 0usize;
    for round in 0..32u8 {
        for port in [53, 123, 443, 9999, 5555] {
            for (local, peer) in [
                (format!("8.8.8.8:{port}"), "10.0.0.2:54321"),
                (format!("[2001:db8::1]:{port}"), "[2001:db8::2]:54321"),
            ] {
                let local = local.parse().unwrap();
                let peer = peer.parse().unwrap();
                let payload = vec![round; round as usize * 3];
                assert_eq!(
                    actual.udp_send_now(local, peer, &payload),
                    original_send(&mut reference, local, peer, &payload)
                );
                assert_state(&actual, &reference);
                for net in [&mut actual, &mut reference] {
                    net.poll(Instant::from_millis(i64::from(round) + 1));
                }
                loop {
                    let packet = actual.take_egress();
                    assert_eq!(packet, reference.take_egress());
                    if packet.is_none() {
                        break;
                    }
                    emitted += 1;
                }
                assert_state(&actual, &reference);
            }
        }
    }
    assert_eq!(emitted, 32 * 4 * 2, "每个有效绑定的 IPv4/IPv6 回包均发出");
}

#[test]
fn full_unbound_and_empty_datagrams_keep_original_accounting() {
    for slots in [0, 1, 2] {
        for bytes in [0, 1, 8] {
            let limits = Limits {
                udp_slots: slots,
                udp_tx_bytes: bytes,
                ..Limits::default()
            };
            let mut actual = Netstack::new(limits);
            let mut reference = Netstack::new(limits);
            let bound: IpEndpoint = "8.8.8.8:53".parse().unwrap();
            actual.ensure_udp(bound.addr, 53, Instant::ZERO);
            reference.ensure_udp(bound.addr, 53, Instant::ZERO);
            let peer = "10.0.0.2:54321".parse().unwrap();
            for payload in [b"".as_slice(), b"x", b"12345678", b"too-large", b"x", b""] {
                for port in [53, 54] {
                    let local: IpEndpoint = format!("8.8.8.8:{port}").parse().unwrap();
                    let key = (local.addr, 53u16);
                    let before = actual.stats().udp_datagrams_out;
                    let tx_before = actual.udp[&key].tx_bytes;
                    let result = actual.udp_send_now(local, peer, payload);
                    assert_eq!(result, original_send(&mut reference, local, peer, payload));
                    if result.is_err() {
                        assert_eq!(actual.stats().udp_datagrams_out, before);
                        assert_eq!(actual.udp[&key].tx_bytes, tx_before);
                    }
                    if port == 54 {
                        assert_eq!(result, Err(UdpSendError::NotBound));
                    }
                    assert_state(&actual, &reference);
                }
            }
        }
    }
}

#[test]
fn udp_bindings_are_scoped_to_local_address_and_reclaimed_when_idle() {
    let limits = Limits {
        udp_idle: smoltcp::time::Duration::from_secs(30),
        ..Limits::default()
    };
    let mut net = Netstack::new(limits);
    let v4: IpEndpoint = "8.8.8.8:53".parse().unwrap();
    let v6: IpEndpoint = "[2001:db8::1]:53".parse().unwrap();
    net.ensure_udp(v4.addr, 53, Instant::ZERO);
    net.ensure_udp(v6.addr, 53, Instant::ZERO);
    assert_eq!(net.udp_binding_count(), 2, "same port, different hosts");
    let peer: IpEndpoint = "10.0.0.2:50000".parse().unwrap();
    assert!(net.udp_send_now(v4, peer, b"a").is_ok());
    assert!(net.udp_send_now(v6, peer, b"b").is_ok());
    let _ = net.expire_idle(Instant::from_millis(29_000));
    assert_eq!(net.udp_binding_count(), 2);
    let _ = net.expire_idle(Instant::from_millis(31_000));
    assert_eq!(net.udp_binding_count(), 0, "idle bindings are reclaimed");
    assert_eq!(
        net.udp_send_now(v4, peer, b"a"),
        Err(UdpSendError::NotBound)
    );
}

#[test]
fn udp_binding_cap_rejects_new_bindings_until_idle_ones_expire() {
    let limits = Limits {
        max_udp_bindings: 1,
        udp_idle: smoltcp::time::Duration::from_secs(30),
        ..Limits::default()
    };
    let mut net = Netstack::new(limits);
    let first: IpEndpoint = "8.8.8.8:53".parse().unwrap();
    let second: IpEndpoint = "1.1.1.1:53".parse().unwrap();
    net.ensure_udp(first.addr, 53, Instant::from_millis(0));
    net.ensure_udp(second.addr, 53, Instant::from_millis(1_000));
    assert_eq!(net.udp_binding_count(), 1);
    assert!(net.udp.contains_key(&(first.addr, 53)));
    assert_eq!(net.stats.udp_rejected, 1);
    net.ensure_udp(second.addr, 53, Instant::from_millis(31_000));
    assert_eq!(net.udp_binding_count(), 1);
    assert!(net.udp.contains_key(&(second.addr, 53)));
}
