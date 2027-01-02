use crate::bridge;

pub const MAX_KEY_LEN: usize = 256 + 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionKey {
    pub key: Vec<u8>,
    pub name_len: usize,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyParts {
    pub key_len: usize,
    pub name_len: usize,
    pub qtype: u16,
    pub qclass: u16,
}

pub fn write_question_key(wire: &[u8], out: &mut [u8]) -> Option<KeyParts> {
    let (parts, key) = bridge::write_question_key(wire, out.len())?;
    if parts.key_len > out.len() || key.len() < parts.key_len {
        return None;
    }
    out[..parts.key_len].copy_from_slice(&key[..parts.key_len]);
    Some(parts)
}

pub fn question_key(wire: &[u8]) -> Option<QuestionKey> {
    bridge::question_key(wire)
}
