//! Partial, reachability-filtered parsing of a DNS response.
//! Ported from nora-adblock 1.7.0 (GPL-3.0)
//! `rust/packet/src/dns.rs`: `parse_dns_response`, `read_dns_name`,
//! `ech_public_names`, `parse_svc_params`.
//!
//! Modifications: built on this crate's `read_name`/`scan_name_wire`
//! and `diting-name-core`; known ECH public names are dropped rather
//! than carried as a third chain kind (the cached and FFI payloads
//! keep their two-kind layout), so every target left is safe to judge
//! on a later cache hit too. With no QNAME nothing is reachable, so a
//! questionless response never contributes a target.
//!
//! Judging more while staying fail-open: counts are capped (64
//! questions, 256 records); a structurally complete but invalid name or
//! record is skipped so the ones after it are still judged; a tail that
//! cannot be located stops the scan keeping what was collected. The
//! reachability closure keeps only targets reachable from a QNAME, so
//! records parked under an unrelated owner in authority/additional
//! neither block a clean answer nor get learned.

use std::collections::HashSet;

use diting_name_core::{clean_server_name, is_ech_public_name};

use crate::bits::{read_record_header, read_u16, RECORD_HEADER_LEN};
use crate::name::{read_name, scan_name_wire};
use crate::response::{format_ipv4, format_ipv6, ChainKind, ChainTarget};

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;
const TYPE_DNAME: u16 = 39;
const TYPE_SVCB: u16 = 64;
const TYPE_HTTPS: u16 = 65;

const SVCB_KEY_IPV4HINT: u16 = 4;
const SVCB_KEY_ECH: u16 = 5;
const SVCB_KEY_IPV6HINT: u16 = 6;

const MAX_QUESTIONS: usize = 64;
const MAX_RECORDS: usize = 256;

/// One alias target with the reachability key it was found under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasTarget {
    pub owner: String,
    pub name: String,
    pub kind: ChainKind,
    /// A DNAME rewrites the queried suffix rather than replacing the
    /// owner itself.
    pub dname: bool,
}

/// Filters alias targets to those reachable from the question names.
/// Shared by the lenient judge ([`response_chain`]) and the strict
/// cache metadata ([`crate::parse_response`]) so both agree on which
/// records may block.
pub fn reachable_targets(qnames: &[String], targets: &[AliasTarget]) -> Vec<ChainTarget> {
    if qnames.is_empty() {
        return Vec::new();
    }
    let reachable = reachable_set(qnames, targets);
    targets
        .iter()
        .filter(|target| reachable.contains(&target.name))
        .map(|target| ChainTarget {
            domain: target.name.clone(),
            kind: target.kind,
        })
        .collect()
}

/// The judge's view of a response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseChain {
    /// Question names, lowercased, punycode for IDN (at most 64).
    pub qnames: Vec<String>,
    pub qtypes: Vec<u16>,
    /// Chain targets reachable from a QNAME, in record order.
    pub targets: Vec<ChainTarget>,
    /// Answer addresses and SVCB hints whose owner is reachable.
    pub addrs: Vec<String>,
    /// False when a cap, an invalid record or a truncated tail cut the
    /// scan short; the collected results are still returned.
    pub complete: bool,
}

/// Extracts the QNAMEs, reachable chain targets and addresses from a
/// response. `None` means "not a response" or "malformed with nothing
/// recoverable": the caller must ACCEPT (fail open). A valid response
/// with no chain targets returns `Some` with empty targets.
pub fn response_chain(wire: &[u8]) -> Option<ResponseChain> {
    if wire.len() < 12 {
        return None;
    }
    if wire[2] & 0x80 == 0 {
        return None; // QR=0: a query, not a response
    }
    let question_count = usize::from(read_u16(wire, 4)?);
    let answer_count = usize::from(read_u16(wire, 6)?);
    let authority_count = usize::from(read_u16(wire, 8)?);
    let additional_count = usize::from(read_u16(wire, 10)?);

    let mut chain = ResponseChain {
        complete: true,
        ..ResponseChain::default()
    };
    let mut targets: Vec<AliasTarget> = Vec::new();
    let mut addrs: Vec<(String, String)> = Vec::new();
    let mut offset = 12usize;

    for index in 0..question_count {
        if index < MAX_QUESTIONS {
            if let Some((name, next)) = read_name(wire, offset, wire.len()) {
                if !name.is_empty() && next + 4 <= wire.len() {
                    chain.qnames.push(name);
                    chain.qtypes.push(read_u16(wire, next)?);
                    offset = next + 4;
                    continue;
                }
            }
        }
        // Capped, or the QNAME is not a hostname: skip its structure so
        // the RR sections stay locatable.
        chain.complete = false;
        match scan_name_wire(wire, offset) {
            Some(next) if next + 4 <= wire.len() => offset = next + 4,
            _ => return None, // questions unreadable: the RRs are unreachable
        }
    }

    let total = answer_count + authority_count + additional_count;
    let records = total.min(MAX_RECORDS);
    if total > MAX_RECORDS {
        chain.complete = false;
    }
    for _ in 0..records {
        if offset == wire.len() {
            // Fewer records than the header declares: the response is
            // incomplete, but what was read still counts.
            chain.complete = false;
            break;
        }
        let owner = match read_name(wire, offset, wire.len()) {
            Some((owner, next)) => (owner, next),
            None => {
                // Invalid owner: skip the record by structure so the
                // ones after it are still judged.
                chain.complete = false;
                match scan_name_wire(wire, offset) {
                    Some(next) if next + RECORD_HEADER_LEN <= wire.len() => {
                        let record = read_record_header(wire, next)?;
                        let end = (next + RECORD_HEADER_LEN).checked_add(record.rd_length)?;
                        if end > wire.len() {
                            break;
                        }
                        offset = end;
                        continue;
                    }
                    _ => break,
                }
            }
        };
        let (owner, header_at) = owner;
        if header_at + RECORD_HEADER_LEN > wire.len() {
            chain.complete = false;
            break;
        }
        let record = read_record_header(wire, header_at)?;
        let rdata = header_at + RECORD_HEADER_LEN;
        let Some(end) = rdata.checked_add(record.rd_length) else {
            chain.complete = false;
            break;
        };
        if end > wire.len() {
            chain.complete = false;
            break; // rdlen overrun: stop here, keep what was collected
        }

        match record.rrtype {
            TYPE_CNAME | TYPE_DNAME => match read_name(wire, rdata, end) {
                Some((target, _)) if !target.is_empty() => {
                    targets.push(AliasTarget {
                        owner,
                        name: target,
                        kind: ChainKind::Cname,
                        dname: record.rrtype == TYPE_DNAME,
                    });
                }
                _ => chain.complete = false, // bad target: skip, keep going
            },
            TYPE_SVCB | TYPE_HTTPS => {
                // SvcPriority(2) + TargetName + SvcParams. RFC 9460
                // forbids compressing TargetName; read_name follows
                // pointers anyway, which only ever judges more.
                if record.rd_length < 3 {
                    chain.complete = false;
                } else {
                    let (target, target_end) = match read_name(wire, rdata + 2, end) {
                        Some((target, next)) => {
                            let target = if target.is_empty() {
                                owner.clone() // "." means the owner itself
                            } else {
                                target
                            };
                            (Some(target), next)
                        }
                        None => {
                            // Invalid TargetName but scannable: drop the
                            // target, still extract the SvcParams.
                            chain.complete = false;
                            (None, scan_name_wire(wire, rdata + 2).unwrap_or(end))
                        }
                    };
                    if let Some(target) = target {
                        targets.push(AliasTarget {
                            owner: owner.clone(),
                            name: target,
                            kind: ChainKind::Svcb,
                            dname: false,
                        });
                    }
                    let params_start = target_end.min(end);
                    extract_svc_params(&wire[params_start..end], &owner, &mut targets, &mut addrs);
                }
            }
            // Addresses are collected from every section (a CNAME
            // target's A records often sit in additional) and filtered
            // by reachability below.
            TYPE_A if record.rd_length == 4 => {
                addrs.push((owner, format_ipv4(&wire[rdata..rdata + 4])));
            }
            TYPE_AAAA if record.rd_length == 16 => {
                addrs.push((owner, format_ipv6(&wire[rdata..rdata + 16])));
            }
            _ => {}
        }
        offset = end;
    }

    if !chain.complete && targets.is_empty() && addrs.is_empty() && chain.qnames.is_empty() {
        return None;
    }

    let reachable = reachable_set(&chain.qnames, &targets);
    chain.targets = targets
        .iter()
        .filter(|target| reachable.contains(&target.name))
        .map(|target| ChainTarget {
            domain: target.name.clone(),
            kind: target.kind,
        })
        .collect();
    chain.addrs = addrs
        .into_iter()
        .filter(|(owner, _)| reachable.contains(owner))
        .map(|(_, address)| address)
        .collect();
    Some(chain)
}

/// SVCB SvcParams (RFC 9460 §2.1: key(2) len(2) value). Only three
/// keys matter: `ech=` (5) public names, `ipv4hint` (4) and
/// `ipv6hint` (6) addresses. A malformed tail stops the params, not
/// the response. Known ECH public names are dropped: they front many
/// sites at once, so blocking one would take down the whole fleet.
fn extract_svc_params(
    params: &[u8],
    owner: &str,
    targets: &mut Vec<AliasTarget>,
    addrs: &mut Vec<(String, String)>,
) {
    let mut rest = params;
    while rest.len() >= 4 {
        let key = u16::from_be_bytes([rest[0], rest[1]]);
        let length = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        rest = &rest[4..];
        if length > rest.len() {
            break; // malformed tail: keep what was read
        }
        let value = &rest[..length];
        match key {
            SVCB_KEY_ECH => {
                for name in ech_public_names(value) {
                    if is_ech_public_name(&name) {
                        continue;
                    }
                    targets.push(AliasTarget {
                        owner: owner.to_string(),
                        name,
                        kind: ChainKind::Svcb,
                        dname: false,
                    });
                }
            }
            SVCB_KEY_IPV4HINT => {
                for chunk in value.as_chunks::<4>().0 {
                    addrs.push((owner.to_string(), format_ipv4(chunk)));
                }
            }
            SVCB_KEY_IPV6HINT => {
                for chunk in value.as_chunks::<16>().0 {
                    addrs.push((owner.to_string(), format_ipv6(chunk)));
                }
            }
            _ => {}
        }
        rest = &rest[length..];
    }
}

/// Public names from an `ECHConfigList`: each ECHConfig's public_name.
/// Layout (draft-ietf-tls-esni / RFC 9849): list_len(2) + entries of
/// version(2) len(2) contents; contents = config_id(1), kem_id(2),
/// public_key(len16+bytes), cipher_suites(len16+bytes),
/// maximum_name_length(1), public_name(len8+bytes), extensions(len16+).
/// Draft versions fe01..fe0d share the layout; a bad entry is skipped,
/// a last entry whose length overruns is mined for whatever is complete
/// inside it, and the list length is clamped to the bytes present. At
/// most 4 names.
pub fn ech_public_names(value: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    if value.len() < 2 {
        return names;
    }
    let list_len = usize::from(u16::from_be_bytes([value[0], value[1]]));
    let mut rest = &value[2..];
    if list_len < rest.len() {
        rest = &rest[..list_len];
    }
    while rest.len() >= 4 {
        let version = u16::from_be_bytes([rest[0], rest[1]]);
        let length = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        rest = &rest[4..];
        let truncated = length > rest.len();
        let config = if truncated { rest } else { &rest[..length] };
        if (0xfe01..=0xfe0d).contains(&version) {
            if let Some(name) = ech_config_public_name(config) {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        if truncated || names.len() >= 4 {
            break;
        }
        rest = &rest[length..];
    }
    names
}

fn ech_config_public_name(config: &[u8]) -> Option<String> {
    // config_id(1) + kem_id(2)
    let mut offset = 3usize;
    // public_key: len16 + bytes
    if offset + 2 > config.len() {
        return None;
    }
    offset += 2 + usize::from(read_u16(config, offset)?);
    // cipher_suites: len16 + bytes
    if offset + 2 > config.len() {
        return None;
    }
    offset += 2 + usize::from(read_u16(config, offset)?);
    // maximum_name_length(1) + public_name: len8 + bytes
    if offset + 2 > config.len() {
        return None;
    }
    offset += 1;
    let length = usize::from(config[offset]);
    offset += 1;
    if length == 0 || offset + length > config.len() {
        return None;
    }
    clean_server_name(&config[offset..offset + length])
}

/// Every name reachable from a QNAME by following alias targets. A
/// DNAME at a parent rewrites the queried suffix, so `a.b.example`
/// plus `b.example -> c.net` makes `a.c.net` reachable.
#[cfg(test)]
mod tests;

const MAX_REACHABLE: usize = 1024;

fn reachable_set(qnames: &[String], targets: &[AliasTarget]) -> HashSet<String> {
    let mut reachable: HashSet<String> = HashSet::new();
    let mut pending: Vec<String> = Vec::new();
    for qname in qnames {
        if reachable.len() >= MAX_REACHABLE {
            break;
        }
        if reachable.insert(qname.clone()) {
            pending.push(qname.clone());
        }
    }
    while let Some(name) = pending.pop() {
        for target in targets {
            if target.owner == name
                && reachable.len() < MAX_REACHABLE
                && reachable.insert(target.name.clone())
            {
                pending.push(target.name.clone());
            }
            if !target.dname || target.owner.is_empty() {
                continue;
            }
            let owner_len = target.owner.len();
            if name.len() <= owner_len
                || name.as_bytes()[name.len() - owner_len - 1] != b'.'
                || !name.ends_with(&target.owner)
            {
                continue;
            }
            if reachable.len() >= MAX_REACHABLE {
                continue;
            }
            let rewritten = format!("{}{}", &name[..name.len() - owner_len], target.name);
            if reachable.insert(rewritten.clone()) {
                pending.push(rewritten);
            }
            if reachable.len() < MAX_REACHABLE && reachable.insert(target.name.clone()) {
                pending.push(target.name.clone());
            }
        }
    }
    reachable
}
