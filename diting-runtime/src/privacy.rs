use std::net::IpAddr;

pub fn is_private_or_loopback(text: &str) -> bool {
    match text.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => diting_gate_core::ipclass::is_loopback_or_internal(&v4.octets()),
        Ok(IpAddr::V6(v6)) => diting_gate_core::ipclass::is_loopback_or_internal(&v6.octets()),
        Err(_) => false,
    }
}

pub fn any_private<'a>(mut addresses: impl Iterator<Item = &'a str>) -> bool {
    addresses.any(is_private_or_loopback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_loopback_ranges_are_rejected() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.0.1",
            "100.64.0.1",
            "0.0.0.0",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:192.168.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b:1::7f00:1",
            "::7f00:1",
            "::a00:1",
            "2002:7f00:1::",
            "2002:a00:1::",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        ] {
            assert!(is_private_or_loopback(ip), "{ip} should be private");
        }
    }

    #[test]
    fn public_addresses_pass() {
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700::1111",
            "100.63.0.1",
            "64:ff9b::808:808",
            "2002:808:808::",
        ] {
            assert!(!is_private_or_loopback(ip), "{ip} should be public");
        }
    }

    #[test]
    fn any_private_scans_the_answer() {
        assert!(any_private(["1.1.1.1", "10.0.0.1"].into_iter()));
        assert!(!any_private(["1.1.1.1", "8.8.8.8"].into_iter()));
    }
}
