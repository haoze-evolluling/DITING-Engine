use std::collections::HashSet;

use diting_dns_wire::{
    pack_name, parse_header, parse_question, read_record_header, section_capacity, unpack_name,
    MIN_RECORD_WIRE_LEN, RECORD_HEADER_LEN,
};
use diting_go_compat::ip::to4;
use diting_go_compat::netaddr::parse_ip;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_AAAA: u16 = 28;
pub const CLASS_INET: u16 = 1;

pub const RCODE_SUCCESS: u16 = 0;
pub const RCODE_SERVFAIL: u16 = 2;
pub const RCODE_NXDOMAIN: u16 = 3;
pub const RCODE_REFUSED: u16 = 5;

pub const REWRITE_ANSWER_TTL: u32 = 300;
pub const LOCAL_ASSET_IPV4: [u8; 4] = [198, 51, 100, 1];

pub const PLAN_OK: u8 = 0;
pub const PLAN_NOT_APPLICABLE: u8 = 1;

pub const RESPONSE_CUSTOM_IP: u8 = 0;
pub const RESPONSE_NXDOMAIN: u8 = 1;
pub const RESPONSE_REFUSED: u8 = 2;
pub const RESPONSE_NO_DATA: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyRecord {
    pub rrtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub name: String,
    pub rdata: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyPlan {
    pub status: u8,
    pub rcode: u16,
    pub recursion_available: bool,
    pub answers: Vec<ReplyRecord>,
}

impl ReplyPlan {
    fn empty(rcode: u16, recursion_available: bool) -> Self {
        ReplyPlan {
            status: PLAN_OK,
            rcode,
            recursion_available,
            answers: Vec::new(),
        }
    }

    fn with(rcode: u16, recursion_available: bool, answers: Vec<ReplyRecord>) -> Self {
        ReplyPlan {
            status: PLAN_OK,
            rcode,
            recursion_available,
            answers,
        }
    }

    fn not_applicable() -> Self {
        ReplyPlan {
            status: PLAN_NOT_APPLICABLE,
            rcode: RCODE_SUCCESS,
            recursion_available: false,
            answers: Vec::new(),
        }
    }

    pub fn is_not_applicable(&self) -> bool {
        self.status == PLAN_NOT_APPLICABLE
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

pub fn parse_query(wire: &[u8]) -> Option<Query> {
    let header = parse_header(wire)?;
    if header.question_count == 0 {
        return None;
    }
    let (question, _) = parse_question(wire, 12, true)?;
    Some(Query {
        name: question.name,
        qtype: question.qtype,
        qclass: question.qclass,
    })
}

fn parse_queries(wire: &[u8]) -> Option<Vec<Query>> {
    let header = parse_header(wire)?;
    if header.question_count == 0 {
        return None;
    }
    let mut queries = Vec::with_capacity(usize::from(header.question_count));
    let mut offset = 12usize;
    for _ in 0..header.question_count {
        let (question, next) = parse_question(wire, offset, true)?;
        if next <= offset {
            return None;
        }
        queries.push(Query {
            name: question.name,
            qtype: question.qtype,
            qclass: question.qclass,
        });
        offset = next;
    }
    Some(queries)
}

fn address_record(query: &Query, rrtype: u16, rdata: Vec<u8>) -> ReplyRecord {
    ReplyRecord {
        rrtype,
        class: CLASS_INET,
        ttl: REWRITE_ANSWER_TTL,
        name: query.name.clone(),
        rdata,
    }
}

pub fn block(query_wire: &[u8], mode: u8) -> Option<ReplyPlan> {
    let queries = parse_queries(query_wire)?;
    let plan = match mode {
        RESPONSE_NXDOMAIN => ReplyPlan::empty(RCODE_NXDOMAIN, false),
        RESPONSE_REFUSED => ReplyPlan::empty(RCODE_REFUSED, false),
        RESPONSE_NO_DATA => ReplyPlan::empty(RCODE_SUCCESS, false),
        _ => {
            let mut answers = Vec::new();
            for query in &queries {
                if query.qtype == TYPE_A {
                    answers.push(address_record(query, TYPE_A, vec![0, 0, 0, 0]));
                } else if query.qtype == TYPE_AAAA {
                    answers.push(address_record(query, TYPE_AAAA, vec![0u8; 16]));
                }
            }
            ReplyPlan::with(RCODE_SUCCESS, false, answers)
        }
    };
    Some(plan)
}

pub fn local_asset(query_wire: &[u8]) -> Option<ReplyPlan> {
    let query = parse_query(query_wire)?;
    let answers = if query.qtype == TYPE_A {
        vec![address_record(&query, TYPE_A, LOCAL_ASSET_IPV4.to_vec())]
    } else {
        Vec::new()
    };
    Some(ReplyPlan::with(RCODE_SUCCESS, false, answers))
}

pub fn ddr(query_wire: &[u8]) -> Option<ReplyPlan> {
    parse_query(query_wire)?;
    Some(ReplyPlan::empty(RCODE_NXDOMAIN, false))
}

pub fn servfail(query_wire: &[u8]) -> Option<ReplyPlan> {
    parse_query(query_wire)?;
    Some(ReplyPlan::empty(RCODE_SERVFAIL, false))
}

pub fn rewrite_ip(query_wire: &[u8], ip: &str) -> Option<ReplyPlan> {
    let query = parse_query(query_wire)?;
    let rdata = if query.qtype == TYPE_AAAA {
        parse_ip(ip)?.to_vec()
    } else if query.qtype == TYPE_A {
        to4(&parse_ip(ip)?)?.to_vec()
    } else {
        return Some(ReplyPlan::with(RCODE_SUCCESS, true, Vec::new()));
    };
    Some(ReplyPlan::with(
        RCODE_SUCCESS,
        true,
        vec![address_record(&query, query.qtype, rdata)],
    ))
}

pub fn rewrite_cname(query_wire: &[u8], target: &str, resolved_wire: &[u8]) -> Option<ReplyPlan> {
    let query = parse_query(query_wire)?;
    let Some(expected_question) = target_question_name(target) else {
        return Some(ReplyPlan::not_applicable());
    };
    let target_owner = normalize_owner(&expected_question);
    if target_owner.is_empty() {
        return Some(ReplyPlan::not_applicable());
    }
    let Some(records) = parse_resolved_answers(resolved_wire, &query, &expected_question) else {
        return Some(ReplyPlan::not_applicable());
    };
    let reachable = reachable_owners(&target_owner, &records);

    let mut answers = Vec::with_capacity(records.len() + 1);
    answers.push(ReplyRecord {
        rrtype: TYPE_CNAME,
        class: CLASS_INET,
        ttl: REWRITE_ANSWER_TTL,
        name: query.name.clone(),
        rdata: fqdn(target).into_bytes(),
    });

    for record in records {
        let wanted = match query.qtype {
            TYPE_A => record.rrtype == TYPE_A && record.rdata.len() == 4,
            TYPE_AAAA => record.rrtype == TYPE_AAAA && record.rdata.len() == 16,
            _ => false,
        };
        if wanted && reachable.contains(&record.owner) {
            answers.push(ReplyRecord {
                rrtype: record.rrtype,
                class: record.class,
                ttl: record.ttl,
                name: record.name,
                rdata: record.rdata,
            });
        }
    }

    if answers.len() == 1 {
        return Some(ReplyPlan::not_applicable());
    }
    Some(ReplyPlan::with(RCODE_SUCCESS, false, answers))
}

struct ResolvedAnswer {
    name: String,
    owner: String,
    rrtype: u16,
    class: u16,
    ttl: u32,
    rdata: Vec<u8>,
    cname_target: Option<String>,
}

fn parse_resolved_answers(
    wire: &[u8],
    query: &Query,
    expected_question: &str,
) -> Option<Vec<ResolvedAnswer>> {
    let header = parse_header(wire)?;
    if !header.is_response() || header.question_count != 1 || header.flags & 0x000f != 0 {
        return None;
    }
    let (question, mut offset) = parse_question(wire, 12, true)?;
    if !question.name.eq_ignore_ascii_case(expected_question)
        || question.qtype != query.qtype
        || question.qclass != query.qclass
    {
        return None;
    }

    let capacity = section_capacity(
        header.answer_count,
        wire.len().saturating_sub(offset),
        MIN_RECORD_WIRE_LEN,
    );
    let mut answers = Vec::with_capacity(capacity);
    for _ in 0..header.answer_count {
        if offset >= wire.len() {
            return None;
        }
        let (name, next) = unpack_name(wire, offset, wire.len())?;
        let record = read_record_header(wire, next)?;
        let rdata_start = next.checked_add(RECORD_HEADER_LEN)?;
        let rdata_end = rdata_start.checked_add(record.rd_length)?;
        if rdata_end > wire.len() {
            return None;
        }
        let cname_target = if record.rrtype == TYPE_CNAME {
            let (target, consumed) = unpack_name(wire, rdata_start, rdata_end)?;
            if consumed != rdata_end {
                return None;
            }
            Some(normalize_owner(&target))
        } else {
            None
        };
        answers.push(ResolvedAnswer {
            owner: normalize_owner(&name),
            name,
            rrtype: record.rrtype,
            class: record.class,
            ttl: record.ttl,
            rdata: wire[rdata_start..rdata_end].to_vec(),
            cname_target,
        });
        offset = rdata_end;
    }
    Some(answers)
}

fn reachable_owners(target: &str, records: &[ResolvedAnswer]) -> HashSet<String> {
    let mut reachable = HashSet::new();
    reachable.insert(target.to_string());
    loop {
        let mut grew = false;
        for record in records {
            if let Some(next) = &record.cname_target {
                if !next.is_empty()
                    && reachable.contains(&record.owner)
                    && reachable.insert(next.clone())
                {
                    grew = true;
                }
            }
        }
        if !grew {
            return reachable;
        }
    }
}

fn normalize_owner(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn target_question_name(target: &str) -> Option<String> {
    let mut wire = Vec::new();
    if !pack_name(&fqdn(target), &mut wire) {
        return None;
    }
    unpack_name(&wire, 0, wire.len()).map(|(name, _)| name)
}

fn fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

#[cfg(test)]
mod tests;

pub fn render(query_wire: &[u8], plan: &ReplyPlan) -> Option<Vec<u8>> {
    if plan.status != PLAN_OK {
        return None;
    }
    let header = parse_header(query_wire)?;
    if header.question_count == 0 {
        return None;
    }
    // Echo the whole question section verbatim, all QDCOUNT entries:
    // a multi-question query must get a response whose question
    // section matches it, or strict stub resolvers discard the reply.
    let mut question_end = 12usize;
    for _ in 0..header.question_count {
        let next = parse_question(query_wire, question_end, true)?.1;
        if next <= question_end {
            return None;
        }
        question_end = next;
    }

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&header.id.to_be_bytes());
    let opcode = header.flags & 0x7800;
    let recursion_desired = header.flags & 0x0100;
    let recursion_available = if plan.recursion_available { 0x0080 } else { 0 };
    let flags = 0x8000 | opcode | recursion_desired | recursion_available | (plan.rcode & 0x000f);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&header.question_count.to_be_bytes());
    out.extend_from_slice(&(plan.answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query_wire[12..question_end]);

    for record in &plan.answers {
        if !pack_name(&record.name, &mut out) {
            return None;
        }
        out.extend_from_slice(&record.rrtype.to_be_bytes());
        out.extend_from_slice(&record.class.to_be_bytes());
        out.extend_from_slice(&record.ttl.to_be_bytes());
        let length_at = out.len();
        out.extend_from_slice(&[0, 0]);

        let start = out.len();
        match record.rrtype {
            TYPE_A => {
                if record.rdata.len() != 4 {
                    return None;
                }
                out.extend_from_slice(&record.rdata);
            }
            TYPE_AAAA => {
                if record.rdata.len() != 16 {
                    return None;
                }
                out.extend_from_slice(&record.rdata);
            }
            TYPE_CNAME => {
                let target = std::str::from_utf8(&record.rdata).ok()?;
                if !pack_name(target, &mut out) {
                    return None;
                }
            }
            _ => return None,
        }
        let length = out.len() - start;
        let length = u16::try_from(length).ok()?;
        out[length_at..length_at + 2].copy_from_slice(&length.to_be_bytes());
    }

    Some(out)
}
