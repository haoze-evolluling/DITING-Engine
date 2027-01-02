use crate::bridge;

pub const LAYOUT_VERSION: u8 = 1;

pub const KIND_UNKNOWN: u8 = 0;
pub const KIND_TLS: u8 = 1;
pub const KIND_HTTP: u8 = 2;

pub fn encode(kind: u8, host: &[u8]) -> Vec<u8> {
    bridge::payload_encode(kind, host)
}

pub fn decode(data: &[u8]) -> Result<(u8, &[u8]), String> {
    let kind = bridge::payload_decode(data)?;
    Ok((kind, &data[6..]))
}

#[cfg(test)]
mod tests;
