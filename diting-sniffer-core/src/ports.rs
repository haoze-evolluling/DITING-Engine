//! Ports whose first bytes the relay sniffs for a TLS ClientHello or
//! HTTP request head.

use crate::bridge;

pub const SNI_PORTS: &[u16] = &[
    443, 8443, 80, 2053, 2083, 2087, 2096, 8080, 8888, 9443, 8000, 8081, 9000, 3128,
];

pub fn is_sniff_port(port: u16) -> bool {
    bridge::is_sniff_port(port)
}

pub const PROBE_MAX_BYTES: usize = 8192;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_and_http_ports_are_sniffed() {
        for port in [80, 443, 8443, 8080, 8888, 3128] {
            assert!(is_sniff_port(port), "port {port}");
        }
        assert_eq!(SNI_PORTS.len(), 14);
    }

    #[test]
    fn dns_and_unrelated_ports_are_not_sniffed() {
        for port in [22, 53, 784, 853, 3306, 5432] {
            assert!(!is_sniff_port(port), "port {port}");
        }
    }

    #[test]
    fn the_probe_cap_fits_a_pq_or_ech_client_hello() {
        assert_eq!(PROBE_MAX_BYTES, 8192);
    }
}
