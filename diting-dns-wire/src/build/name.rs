use std::collections::HashMap;

use crate::bridge;

#[allow(dead_code)]
const MAX_POINTER_OFFSET: usize = 0x3fff;

#[derive(Debug)]
pub struct NameWriter {
    pub(crate) offsets: HashMap<Vec<u8>, u16>,
    pub(crate) handle: u64,
}

impl Default for NameWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for NameWriter {
    fn clone(&self) -> Self {
        let handle = bridge::name_writer_clone(self.handle);
        let offsets = if handle == 0 {
            HashMap::new()
        } else {
            bridge::name_writer_offsets(handle)
        };
        Self { offsets, handle }
    }
}

impl Drop for NameWriter {
    fn drop(&mut self) {
        bridge::name_writer_free(self.handle);
        self.handle = 0;
    }
}

impl NameWriter {
    pub fn new() -> Self {
        let handle = bridge::name_writer_new();
        Self {
            offsets: HashMap::new(),
            handle,
        }
    }

    pub fn clear(&mut self) {
        bridge::name_writer_clear(self.handle);
        self.offsets.clear();
    }

    pub fn write_name(&mut self, out: &mut Vec<u8>, name: &str) -> bool {
        let (ok, suffix) = bridge::name_writer_write(self.handle, out.len(), name);
        if ok {
            out.extend_from_slice(&suffix);
        }
        self.offsets = bridge::name_writer_offsets(self.handle);
        ok
    }
}

pub fn encode_name(out: &mut Vec<u8>, name: &str) -> bool {
    let (ok, suffix) = bridge::encode_name(out.len(), name);
    if ok {
        out.extend_from_slice(&suffix);
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_plain_and_root_names() {
        let mut out = Vec::new();
        assert!(encode_name(&mut out, "example.test."));
        assert_eq!(out, b"\x07example\x04test\x00".to_vec());

        let mut root = Vec::new();
        assert!(encode_name(&mut root, "."));
        assert_eq!(root, vec![0]);
    }

    #[test]
    fn rejects_names_unpack_name_could_not_produce() {
        for name in [
            "",
            ".leading.",
            "double..dot.",
            "trailing\\",
            "a\\300.example.",
        ] {
            let mut out = Vec::new();
            assert!(!encode_name(&mut out, name), "{name:?}");
            assert!(out.is_empty());
        }
    }

    #[test]
    fn compression_reuses_the_longest_suffix() {
        let mut writer = NameWriter::new();
        let mut out = vec![0u8; 12];
        assert!(writer.write_name(&mut out, "www.example.test."));
        let second = out.len();
        assert!(writer.write_name(&mut out, "mail.example.test."));
        assert_eq!(&out[second..second + 5], b"\x04mail");
        assert_eq!(out[second + 5], 0xc0);
        assert_eq!(out[second + 6], 0x10);
    }

    #[test]
    fn transferred_suffix_keys_keep_first_offsets_and_survive_clear() {
        let mut writer = NameWriter::new();
        let mut out = vec![0u8; 12];
        assert!(writer.write_name(&mut out, "WWW.Example.Test."));
        assert_eq!(
            writer.offsets[b"\x03www\x07example\x04test\x00".as_slice()],
            12
        );
        assert_eq!(writer.offsets[b"\x07example\x04test\x00".as_slice()], 16);
        assert_eq!(writer.offsets[b"\x04test\x00".as_slice()], 24);
        let next = out.len();
        assert!(writer.write_name(&mut out, "mail.example.test."));
        assert_eq!(&out[next..], b"\x04mail\xc0\x10");
        assert_eq!(writer.offsets[b"\x07example\x04test\x00".as_slice()], 16);
        assert_eq!(writer.offsets.len(), 4);

        let cloned = writer.clone();
        assert_eq!(cloned.offsets, writer.offsets);
        writer.clear();
        out.clear();
        assert!(writer.write_name(&mut out, "Example.Test."));
        assert_eq!(&out, b"\x07Example\x04Test\x00");
    }

    #[test]
    fn offsets_beyond_the_pointer_limit_are_not_cached() {
        let mut writer = NameWriter::new();
        let mut out = vec![0u8; MAX_POINTER_OFFSET + 1];
        for _ in 0..2 {
            let start = out.len();
            assert!(writer.write_name(&mut out, "example.test."));
            assert_eq!(&out[start..], b"\x07example\x04test\x00");
            assert!(writer.offsets.is_empty());
        }
    }

    #[test]
    fn escaped_suffixes_still_compress_case_insensitively() {
        let mut writer = NameWriter::new();
        let mut out = Vec::new();
        assert!(writer.write_name(&mut out, r"a\.b.example."));
        let start = out.len();
        assert!(writer.write_name(&mut out, r"A\046B.EXAMPLE."));
        assert_eq!(&out[start..], &[0xc0, 0x00]);
    }

    #[test]
    fn full_name_match_is_a_single_pointer() {
        let mut writer = NameWriter::new();
        let mut out = Vec::new();
        assert!(writer.write_name(&mut out, "example.test."));
        let second = out.len();
        assert!(writer.write_name(&mut out, "EXAMPLE.TEST."));
        assert_eq!(&out[second..], &[0xc0, 0x00]);
    }
}
