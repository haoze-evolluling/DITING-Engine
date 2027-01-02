use crate::bridge;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rrtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

pub fn parse_answer_records(wire: &[u8]) -> Option<Vec<Record>> {
    bridge::parse_answer_records(wire)
}
