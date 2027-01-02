use std::collections::HashSet;

use crate::bridge;
use crate::response::{ChainKind, ChainTarget};

#[allow(dead_code)]
const TYPE_CNAME: u16 = 5;
#[allow(dead_code)]
const TYPE_DNAME: u16 = 39;
#[allow(dead_code)]
const SVCB_KEY_ECH: u16 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct AliasTarget {
    pub owner: String,
    pub name: String,
    pub kind: ChainKind,
    pub dname: bool,
}

#[allow(dead_code)]
pub fn reachable_targets(qnames: &[String], targets: &[AliasTarget]) -> Vec<ChainTarget> {
    bridge::reachable_targets(qnames, targets)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseChain {
    pub qnames: Vec<String>,
    pub qtypes: Vec<u16>,
    pub targets: Vec<ChainTarget>,
    pub addrs: Vec<String>,
    pub complete: bool,
}

pub fn response_chain(wire: &[u8]) -> Option<ResponseChain> {
    bridge::response_chain(wire)
}

pub fn ech_public_names(value: &[u8]) -> Vec<String> {
    bridge::ech_public_names(value)
}

#[cfg(test)]
mod tests;

#[allow(dead_code)]
const MAX_REACHABLE: usize = 1024;

#[allow(dead_code)]
fn reachable_set(qnames: &[String], targets: &[AliasTarget]) -> HashSet<String> {
    bridge::reachable_names(qnames, targets)
}
