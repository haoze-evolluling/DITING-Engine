use crate::bridge;

pub const RECORD_HEADER_LEN: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    pub rrtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rd_length: usize,
}

pub fn read_u16(wire: &[u8], offset: usize) -> Option<u16> {
    bridge::read_u16(wire, offset)
}

pub fn read_u32(wire: &[u8], offset: usize) -> Option<u32> {
    bridge::read_u32(wire, offset)
}

pub fn read_record_header(wire: &[u8], offset: usize) -> Option<RecordHeader> {
    bridge::read_record_header(wire, offset)
}
