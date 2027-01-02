use crate::bridge;
use crate::rules::Rule;

pub const LAYOUT_VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchRequest {
    pub scheme: String,
    pub host: String,
    pub path: String,
}

pub fn decode_rules(payload: &[u8]) -> Option<Vec<(String, String)>> {
    bridge::decode_rules(payload)
}

pub fn build_rules(rules: &[(String, String)]) -> Vec<Rule> {
    bridge::build_rules(rules)
}

pub fn decode_match(payload: &[u8]) -> Option<MatchRequest> {
    bridge::decode_match(payload)
}

pub fn encode_match(rules: &[Rule], request: &MatchRequest) -> Vec<u8> {
    bridge::encode_match(rules, request)
}

#[cfg(test)]
mod tests;
