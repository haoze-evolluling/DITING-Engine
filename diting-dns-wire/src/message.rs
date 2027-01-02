use crate::bits::RECORD_HEADER_LEN;
use crate::bridge;

pub const MIN_QUESTION_WIRE_LEN: usize = 1 + 4;
pub const MIN_RECORD_WIRE_LEN: usize = 1 + RECORD_HEADER_LEN;

pub fn section_capacity(count: u16, remaining: usize, min_element_len: usize) -> usize {
    bridge::section_capacity(count, remaining, min_element_len)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageHeader {
    pub id: u16,
    pub flags: u16,
    pub question_count: u16,
    pub answer_count: u16,
    pub authority_count: u16,
    pub additional_count: u16,
}

impl MessageHeader {
    pub fn is_response(self) -> bool {
        self.flags & 0x8000 != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

pub fn parse_header(wire: &[u8]) -> Option<MessageHeader> {
    bridge::parse_header(wire)
}

pub fn parse_question(wire: &[u8], offset: usize, strict: bool) -> Option<(Question, usize)> {
    bridge::parse_question(wire, offset, strict)
}
