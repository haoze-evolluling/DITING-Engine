use diting_cpp_sys::{call_request, Reader, Writer};

use crate::match_rule::Decision;
use crate::payload::MatchRequest;
use crate::rules::{MatchScope, Rule};

const OP_NORMALIZE: u32 = 0;
const OP_NORMALIZE_ALL: u32 = 1;
const OP_PATTERN_MATCHES: u32 = 2;
const OP_DECIDE: u32 = 3;
const OP_RULE_INDEX_NEW: u32 = 4;
const OP_RULE_INDEX_FREE: u32 = 5;
const OP_RULE_INDEX_IS_EMPTY: u32 = 6;
const OP_RULE_INDEX_LEN: u32 = 7;
const OP_RULE_INDEX_DECIDE: u32 = 8;
const OP_DECODE_RULES: u32 = 9;
const OP_BUILD_RULES: u32 = 10;
const OP_DECODE_MATCH: u32 = 11;
const OP_ENCODE_MATCH: u32 = 12;

fn scope_code(scope: MatchScope) -> u8 {
    match scope {
        MatchScope::Url => 0,
        MatchScope::HostPath => 1,
        MatchScope::Path => 2,
    }
}

fn scope_from_code(code: u8) -> Option<MatchScope> {
    match code {
        0 => Some(MatchScope::Url),
        1 => Some(MatchScope::HostPath),
        2 => Some(MatchScope::Path),
        _ => None,
    }
}

pub(crate) fn write_rule(writer: &mut Writer, rule: &Rule) {
    writer.boolean(rule.allow);
    writer.text(&rule.pattern);
    writer.u8(scope_code(rule.scope));
}

pub(crate) fn read_rule(reader: &mut Reader<'_>) -> Option<Rule> {
    let allow = reader.boolean()?;
    let pattern = reader.text()?;
    let scope = scope_from_code(reader.u8()?)?;
    Some(Rule {
        allow,
        pattern,
        scope,
    })
}

fn write_rules(writer: &mut Writer, rules: &[Rule]) {
    writer.list(rules, write_rule);
}

fn read_rules(reader: &mut Reader<'_>) -> Option<Vec<Rule>> {
    reader.list(read_rule)
}

fn write_pairs(writer: &mut Writer, pairs: &[(String, String)]) {
    writer.list(pairs, |writer, (kind, pattern)| {
        writer.text(kind);
        writer.text(pattern);
    });
}

fn read_pairs(reader: &mut Reader<'_>) -> Option<Vec<(String, String)>> {
    reader.list(|reader| Some((reader.text()?, reader.text()?)))
}

fn read_decision(reader: &mut Reader<'_>) -> Option<Decision> {
    Some(Decision {
        matched: reader.boolean()?,
        blocked: reader.boolean()?,
        pattern: reader.text()?,
        domain_host: reader.text()?,
    })
}

fn decode_decision(output: &[u8]) -> Decision {
    let mut reader = Reader::new(output);
    let decision = read_decision(&mut reader).unwrap_or(Decision {
        matched: false,
        blocked: false,
        pattern: String::new(),
        domain_host: String::new(),
    });
    if !reader.at_end() {
        return Decision {
            matched: false,
            blocked: false,
            pattern: String::new(),
            domain_host: String::new(),
        };
    }
    decision
}

pub(crate) fn normalize(kind: &str, pattern: &str) -> Option<Rule> {
    let mut writer = Writer::new();
    writer.text(kind);
    writer.text(pattern);
    let output = call_request(OP_NORMALIZE, &writer.data).ok()?;
    let mut reader = Reader::new(&output);
    let rule = reader.optional(read_rule)?;
    if !reader.at_end() {
        return None;
    }
    rule
}

pub(crate) fn normalize_all(rules: &[(String, String)]) -> Vec<Rule> {
    let mut writer = Writer::new();
    write_pairs(&mut writer, rules);
    let Ok(output) = call_request(OP_NORMALIZE_ALL, &writer.data) else {
        return Vec::new();
    };
    let mut reader = Reader::new(&output);
    match read_rules(&mut reader) {
        Some(values) if reader.at_end() => values,
        _ => Vec::new(),
    }
}

pub(crate) fn pattern_matches(pattern: &str, haystack: &str) -> bool {
    let mut writer = Writer::new();
    writer.text(pattern);
    writer.text(haystack);
    let Ok(output) = call_request(OP_PATTERN_MATCHES, &writer.data) else {
        return false;
    };
    let mut reader = Reader::new(&output);
    match reader.boolean() {
        Some(value) if reader.at_end() => value,
        _ => false,
    }
}

pub(crate) fn decide(rules: &[Rule], scheme: &str, host: &str, path: &str) -> Decision {
    let mut writer = Writer::new();
    write_rules(&mut writer, rules);
    writer.text(scheme);
    writer.text(host);
    writer.text(path);
    match call_request(OP_DECIDE, &writer.data) {
        Ok(output) => decode_decision(&output),
        Err(_) => decode_decision(&[]),
    }
}

pub(crate) fn rule_index_new(rules: &[Rule]) -> u64 {
    let mut writer = Writer::new();
    write_rules(&mut writer, rules);
    let Ok(output) = call_request(OP_RULE_INDEX_NEW, &writer.data) else {
        return 0;
    };
    let mut reader = Reader::new(&output);
    match reader.u64() {
        Some(handle) if reader.at_end() => handle,
        _ => 0,
    }
}

pub(crate) fn rule_index_free(handle: u64) {
    if handle == 0 {
        return;
    }
    let mut writer = Writer::new();
    writer.u64(handle);
    let _ = call_request(OP_RULE_INDEX_FREE, &writer.data);
}

pub(crate) fn rule_index_is_empty(handle: u64) -> bool {
    if handle == 0 {
        return true;
    }
    let mut writer = Writer::new();
    writer.u64(handle);
    let Ok(output) = call_request(OP_RULE_INDEX_IS_EMPTY, &writer.data) else {
        return true;
    };
    let mut reader = Reader::new(&output);
    match reader.boolean() {
        Some(value) if reader.at_end() => value,
        _ => true,
    }
}

pub(crate) fn rule_index_len(handle: u64) -> usize {
    if handle == 0 {
        return 0;
    }
    let mut writer = Writer::new();
    writer.u64(handle);
    let Ok(output) = call_request(OP_RULE_INDEX_LEN, &writer.data) else {
        return 0;
    };
    let mut reader = Reader::new(&output);
    match reader.u64() {
        Some(value) if reader.at_end() => value as usize,
        _ => 0,
    }
}

pub(crate) fn rule_index_decide(handle: u64, scheme: &str, host: &str, path: &str) -> Decision {
    if handle == 0 {
        return decode_decision(&[]);
    }
    let mut writer = Writer::new();
    writer.u64(handle);
    writer.text(scheme);
    writer.text(host);
    writer.text(path);
    match call_request(OP_RULE_INDEX_DECIDE, &writer.data) {
        Ok(output) => decode_decision(&output),
        Err(_) => decode_decision(&[]),
    }
}

pub(crate) fn decode_rules(payload: &[u8]) -> Option<Vec<(String, String)>> {
    let mut writer = Writer::new();
    writer.bytes(payload);
    let output = call_request(OP_DECODE_RULES, &writer.data).ok()?;
    let mut reader = Reader::new(&output);
    let rules = reader.optional(read_pairs)?;
    if !reader.at_end() {
        return None;
    }
    rules
}

pub(crate) fn build_rules(rules: &[(String, String)]) -> Vec<Rule> {
    let mut writer = Writer::new();
    write_pairs(&mut writer, rules);
    let Ok(output) = call_request(OP_BUILD_RULES, &writer.data) else {
        return Vec::new();
    };
    let mut reader = Reader::new(&output);
    match read_rules(&mut reader) {
        Some(values) if reader.at_end() => values,
        _ => Vec::new(),
    }
}

pub(crate) fn decode_match(payload: &[u8]) -> Option<MatchRequest> {
    let mut writer = Writer::new();
    writer.bytes(payload);
    let output = call_request(OP_DECODE_MATCH, &writer.data).ok()?;
    let mut reader = Reader::new(&output);
    let request = reader.optional(|reader| {
        Some(MatchRequest {
            scheme: reader.text()?,
            host: reader.text()?,
            path: reader.text()?,
        })
    })?;
    if !reader.at_end() {
        return None;
    }
    request
}

pub(crate) fn encode_match(rules: &[Rule], request: &MatchRequest) -> Vec<u8> {
    let mut writer = Writer::new();
    write_rules(&mut writer, rules);
    writer.text(&request.scheme);
    writer.text(&request.host);
    writer.text(&request.path);
    let Ok(output) = call_request(OP_ENCODE_MATCH, &writer.data) else {
        return Vec::new();
    };
    let mut reader = Reader::new(&output);
    match reader.bytes() {
        Some(bytes) if reader.at_end() => bytes.to_vec(),
        _ => Vec::new(),
    }
}
