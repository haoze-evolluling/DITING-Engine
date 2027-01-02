use crate::bridge;

pub const MAX_NAME_WIRE_OCTETS: i32 = 255;

pub fn read_name(wire: &[u8], start: usize, limit: usize) -> Option<(String, usize)> {
    bridge::read_name(wire, start, limit)
}

pub fn unpack_name(wire: &[u8], start: usize, limit: usize) -> Option<(String, usize)> {
    bridge::unpack_name(wire, start, limit)
}

pub fn skip_name(wire: &[u8], start: usize, limit: usize) -> Option<usize> {
    bridge::skip_name(wire, start, limit)
}

pub fn scan_name_wire(wire: &[u8], start: usize) -> Option<usize> {
    bridge::scan_name_wire(wire, start)
}

pub fn pack_name(name: &str, out: &mut Vec<u8>) -> bool {
    let (ok, wire) = bridge::pack_name(name);
    if ok {
        out.extend_from_slice(&wire);
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_name_matches_unpack_name_on_valid_and_invalid_inputs() {
        let mut wire = Vec::new();
        assert!(pack_name("www.example.com.", &mut wire));
        let second_start = wire.len();
        wire.extend_from_slice(&[3, b's', b'u', b'b', 0xc0, 0x04]);
        let root_start = wire.len();
        wire.push(0);

        for start in [0, second_start, root_start] {
            let expected = unpack_name(&wire, start, wire.len()).map(|(_, end)| end);
            assert_eq!(skip_name(&wire, start, wire.len()), expected);
        }

        let loop_wire = [0xc0, 0x00];
        assert_eq!(unpack_name(&loop_wire, 0, loop_wire.len()), None);
        assert_eq!(skip_name(&loop_wire, 0, loop_wire.len()), None);

        let truncated = [5, b'a', b'b'];
        assert_eq!(unpack_name(&truncated, 0, truncated.len()), None);
        assert_eq!(skip_name(&truncated, 0, truncated.len()), None);
    }

    #[test]
    fn read_name_normalizes_and_rejects_non_hostnames() {
        let mut wire = Vec::new();
        assert!(pack_name("WWW.Example.COM.", &mut wire));
        let (name, end) = read_name(&wire, 0, wire.len()).expect("hostname");
        assert_eq!(name, "www.example.com");
        assert_eq!(end, wire.len());

        let compressed = [0xc0, 0x00];
        assert_eq!(
            read_name(&compressed, 0, compressed.len()),
            None,
            "self pointer"
        );

        let root = [0u8];
        assert_eq!(
            read_name(&root, 0, root.len()),
            Some((String::new(), 1)),
            "a root name is distinct from a malformed one"
        );

        let mut star = Vec::new();
        assert!(pack_name("*.ads.example.", &mut star));
        assert_eq!(read_name(&star, 0, star.len()), None, "star inside a label");

        let mut escaped = Vec::new();
        assert!(pack_name("a\\.b.example.", &mut escaped));
        assert_eq!(
            read_name(&escaped, 0, escaped.len()),
            None,
            "escaped names are display forms, not hostnames"
        );

        let mut idn = Vec::new();
        assert!(pack_name("bücher.example.", &mut idn));
        assert_eq!(
            read_name(&idn, 0, idn.len())
                .map(|(name, _)| name)
                .as_deref(),
            Some("xn--bcher-kva.example")
        );
    }

    #[test]
    fn read_name_honours_the_limit_for_pointers() {
        let mut wire = Vec::new();
        assert!(pack_name("example.com.", &mut wire));
        let tail = wire.len();
        wire.extend_from_slice(&[3, b'w', b'w', b'w', 0xc0, 0x00]);
        assert!(read_name(&wire, tail, wire.len()).is_some());
        assert_eq!(
            read_name(&wire, tail, tail + 4),
            None,
            "the pointer target must stay inside the limit"
        );
    }
}
