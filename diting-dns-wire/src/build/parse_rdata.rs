use crate::bridge;
use crate::build::rdata::{RData, SvcParam};

pub fn parse_rdata(wire: &[u8], start: usize, rdlength: usize, rtype: u16) -> Option<RData> {
    bridge::parse_rdata(wire, start, rdlength, rtype)
}

pub fn decode_svc_params(bytes: &[u8]) -> Option<Vec<SvcParam>> {
    bridge::decode_svc_params(bytes)
}
