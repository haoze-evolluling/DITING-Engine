use crate::bits::{read_record_header, read_u16, read_u32, RECORD_HEADER_LEN};
use crate::chain::{ech_public_names, reachable_targets, AliasTarget};
use crate::name::{read_name, scan_name_wire, skip_name};

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_AAAA: u16 = 28;
const TYPE_DNAME: u16 = 39;
const TYPE_OPT: u16 = 41;
const TYPE_SVCB: u16 = 64;
const TYPE_HTTPS: u16 = 65;
const SVCB_KEY_ECH: u16 = 5;
const SVCB_KEY_IPV6HINT: u16 = 6;
const RCODE_NAME_ERROR: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainKind {
    Cname,
    Svcb,
}

impl ChainKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChainKind::Cname => "cname",
            ChainKind::Svcb => "svcb",
        }
    }

    pub fn code(self) -> u8 {
        match self {
            ChainKind::Cname => 0,
            ChainKind::Svcb => 1,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(ChainKind::Cname),
            1 => Some(ChainKind::Svcb),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainTarget {
    pub domain: String,
    pub kind: ChainKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseMeta {
    pub truncated: bool,
    pub rcode: u8,
    pub answer_count: u16,
    pub min_ttl: Option<u32>,
    pub negative_ttl: Option<u32>,
    pub answer_ttl_offsets: Vec<u16>,
    pub authority_ttl_offsets: Vec<u16>,
    pub chain_targets: Vec<ChainTarget>,
    pub ips: Vec<String>,
    pub resolved_ips: String,
    pub blocked: bool,
    pub has_ipv6_hints: bool,
}

pub fn parse_response(wire: &[u8]) -> Option<ResponseMeta> {
    if wire.len() < 12 {
        return None;
    }
    let flags = read_u16(wire, 2)?;
    let question_count = read_u16(wire, 4)? as usize;
    let answer_count = read_u16(wire, 6)? as usize;
    let authority_count = read_u16(wire, 8)? as usize;
    let additional_count = read_u16(wire, 10)? as usize;

    // Cache metadata stays strict: a response whose names this crate
    // cannot normalize is not cached at all (its wire would still be
    // served verbatim, so a lenient metadata pass would let cache hits
    // skip judging records the live path rejects).
    let mut offset = 12usize;
    let mut qnames: Vec<String> = Vec::new();
    for _ in 0..question_count {
        let (name, next) = read_name(wire, offset, wire.len())?;
        if !name.is_empty() {
            qnames.push(name);
        }
        if next + 4 > wire.len() {
            return None;
        }
        offset = next + 4;
    }

    let mut meta = ResponseMeta {
        truncated: flags & 0x0200 != 0,
        rcode: (flags & 0x000f) as u8,
        ..ResponseMeta::default()
    };
    let mut first_soa: Option<(u32, u32)> = None;
    let mut parsed_answers = 0usize;
    let mut aliases: Vec<AliasTarget> = Vec::new();

    for index in 0..answer_count + authority_count + additional_count {
        let (owner, header) = read_name(wire, offset, wire.len())?;
        if header + RECORD_HEADER_LEN > wire.len() {
            return None;
        }
        let record = read_record_header(wire, header)?;
        let rdata = header + RECORD_HEADER_LEN;
        let rdata_end = rdata + record.rd_length;
        if rdata_end > wire.len() {
            return None;
        }
        if matches!(record.rrtype, TYPE_SVCB | TYPE_HTTPS)
            && !meta.has_ipv6_hints
            && svcb_has_ipv6_hint(wire, rdata, rdata_end)
        {
            meta.has_ipv6_hints = true;
        }

        if index < answer_count {
            parse_answer(
                wire,
                record.rrtype,
                record.ttl,
                record.rd_length,
                header,
                rdata_end,
                &mut meta,
            )?;
            parsed_answers += 1;
        } else if index < answer_count + authority_count {
            if record.rrtype != TYPE_OPT && (meta.rcode == RCODE_NAME_ERROR || parsed_answers == 0)
            {
                meta.authority_ttl_offsets.push(to_offset(header + 4)?);
            }
            if record.rrtype == TYPE_SOA && first_soa.is_none() {
                first_soa = Some(parse_soa(
                    wire,
                    record.ttl,
                    record.rd_length,
                    rdata,
                    rdata_end,
                )?);
            }
        }
        collect_alias_target(wire, &owner, record.rrtype, rdata, rdata_end, &mut aliases);
        offset = rdata_end;
    }
    if offset != wire.len() {
        return None;
    }
    meta.answer_count = parsed_answers as u16;
    // Cache hits judge chain targets without re-reading the wire, so
    // they must carry the same QNAME-reachable set the live path sees.
    meta.chain_targets = reachable_targets(&qnames, &aliases);

    if let Some((soa_ttl, minttl)) = first_soa {
        let mut ttl = minttl;
        if ttl == 0 || (soa_ttl > 0 && soa_ttl < ttl) {
            ttl = soa_ttl;
        }
        meta.negative_ttl = Some(ttl);
        if meta.min_ttl.is_none() {
            meta.min_ttl = Some(ttl);
        }
    }

    meta.blocked = !meta.ips.is_empty()
        && meta.ips.iter().all(|text| {
            text.parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_unspecified() || address.is_loopback())
        });
    meta.resolved_ips = meta.ips.join(",");
    Some(meta)
}

fn svcb_has_ipv6_hint(wire: &[u8], rdata: usize, rdata_end: usize) -> bool {
    if rdata_end < rdata + 3 {
        return true;
    }
    let Some((_, mut params_at)) = read_name(wire, rdata + 2, rdata_end) else {
        return true;
    };
    while params_at < rdata_end {
        if params_at + 4 > rdata_end {
            return true;
        }
        let Some(key) = read_u16(wire, params_at) else {
            return true;
        };
        let Some(length) = read_u16(wire, params_at + 2) else {
            return true;
        };
        params_at += 4;
        let length = usize::from(length);
        if params_at + length > rdata_end {
            return true;
        }
        if key == SVCB_KEY_IPV6HINT {
            return true;
        }
        params_at += length;
    }
    false
}

pub fn patch_response(wire: &[u8], offsets: &[u16], query_id: u16, ttl: u32) -> Option<Vec<u8>> {
    let mut patched = vec![0u8; wire.len()];
    if patch_response_into(wire, offsets, query_id, ttl, &mut patched) {
        Some(patched)
    } else {
        None
    }
}

pub fn patch_response_into(
    wire: &[u8],
    offsets: &[u16],
    query_id: u16,
    ttl: u32,
    out: &mut [u8],
) -> bool {
    if wire.len() < 12 || out.len() < wire.len() {
        return false;
    }
    out[..wire.len()].copy_from_slice(wire);
    out[0..2].copy_from_slice(&query_id.to_be_bytes());
    for &offset in offsets {
        let start = offset as usize;
        if start + 4 <= wire.len() {
            out[start..start + 4].copy_from_slice(&ttl.to_be_bytes());
        }
    }
    true
}

fn parse_answer(
    wire: &[u8],
    rrtype: u16,
    ttl: u32,
    rd_length: usize,
    header: usize,
    rdata_end: usize,
    meta: &mut ResponseMeta,
) -> Option<()> {
    let rdata = header + 10;
    if rrtype != TYPE_OPT {
        meta.min_ttl = Some(match meta.min_ttl {
            Some(current) if current <= ttl => current,
            _ => ttl,
        });
        meta.answer_ttl_offsets.push(to_offset(header + 4)?);
    }

    if rd_length == 0 {
        return Some(());
    }

    match rrtype {
        TYPE_A => {
            if rd_length != 4 {
                return None;
            }
            push_ip(meta, format_ipv4(&wire[rdata..rdata_end]));
        }
        TYPE_AAAA => {
            if rd_length != 16 {
                return None;
            }
            push_ip(meta, format_ipv6(&wire[rdata..rdata_end]));
        }
        TYPE_CNAME | TYPE_DNAME => {
            let (_, end) = read_name(wire, rdata, rdata_end)?;
            if end != rdata_end {
                return None;
            }
        }
        TYPE_SVCB | TYPE_HTTPS => {
            if rd_length < 3 {
                return None;
            }
            let (_, end) = read_name(wire, rdata + 2, rdata_end)?;
            if end > rdata_end {
                return None;
            }
        }
        _ => {}
    }
    Some(())
}

/// Adds the alias target of one record (if it has one) to `aliases`.
/// `owner` is a normalized hostname. A malformed target is dropped:
/// cache metadata must never claim a target the live judge would not
/// see.
fn collect_alias_target(
    wire: &[u8],
    owner: &str,
    rrtype: u16,
    rdata: usize,
    rdata_end: usize,
    aliases: &mut Vec<AliasTarget>,
) {
    match rrtype {
        TYPE_CNAME | TYPE_DNAME => {
            if let Some((name, _)) = read_name(wire, rdata, rdata_end) {
                if !name.is_empty() {
                    aliases.push(AliasTarget {
                        owner: owner.to_string(),
                        name,
                        kind: ChainKind::Cname,
                        dname: rrtype == TYPE_DNAME,
                    });
                }
            }
        }
        TYPE_SVCB | TYPE_HTTPS => {
            if rdata_end < rdata + 3 {
                return;
            }
            let target_at = rdata + 2;
            let (name, params_at) = match read_name(wire, target_at, rdata_end) {
                Some((name, next)) if !name.is_empty() => (Some(name), next),
                Some((_, next)) => (Some(owner.to_string()), next), // "." = owner
                None => (None, scan_name_wire(wire, target_at).unwrap_or(rdata_end)),
            };
            if let Some(name) = name {
                aliases.push(AliasTarget {
                    owner: owner.to_string(),
                    name,
                    kind: ChainKind::Svcb,
                    dname: false,
                });
            }
            extract_ech_targets(wire, owner, params_at.min(rdata_end), rdata_end, aliases);
        }
        _ => {}
    }
}

/// SVCB `ech=` (key 5): pull each ECHConfig public_name. The ECH
/// payload is opaque here, so `ech_public_names` tolerates drafts
/// fe01..fe0d, a bad entry and an overrunning last entry. Known
/// public names are not aliases of one site and are skipped.
fn extract_ech_targets(
    wire: &[u8],
    owner: &str,
    mut params_at: usize,
    rdata_end: usize,
    aliases: &mut Vec<AliasTarget>,
) {
    while params_at + 4 <= rdata_end {
        let Some(key) = read_u16(wire, params_at) else {
            return;
        };
        let Some(length) = read_u16(wire, params_at + 2) else {
            return;
        };
        params_at += 4;
        let length = usize::from(length);
        if params_at + length > rdata_end {
            return;
        }
        if key == SVCB_KEY_ECH {
            for name in ech_public_names(&wire[params_at..params_at + length]) {
                if diting_name_core::is_ech_public_name(&name) {
                    continue;
                }
                aliases.push(AliasTarget {
                    owner: owner.to_string(),
                    name,
                    kind: ChainKind::Svcb,
                    dname: false,
                });
            }
        }
        params_at += length;
    }
}

fn parse_soa(
    wire: &[u8],
    ttl: u32,
    rd_length: usize,
    rdata: usize,
    rdata_end: usize,
) -> Option<(u32, u32)> {
    if rd_length == 0 {
        return Some((ttl, 0));
    }
    let offset = skip_name(wire, rdata, rdata_end)?;
    if offset == rdata_end {
        return Some((ttl, 0));
    }
    let offset = skip_name(wire, offset, rdata_end)?;
    let remaining = rdata_end - offset;
    match remaining {
        0 | 4 | 8 | 12 | 16 => Some((ttl, 0)),
        20 => Some((ttl, read_u32(wire, offset + 16)?)),
        _ => None,
    }
}

fn push_ip(meta: &mut ResponseMeta, address: String) {
    if meta.ips.iter().any(|seen| seen == &address) {
        return;
    }
    meta.ips.push(address);
}

pub fn format_ipv4(bytes: &[u8]) -> String {
    format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])
}

pub fn format_ipv6(bytes: &[u8]) -> String {
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&bytes[..16]);
    let mapped = raw[..10].iter().all(|byte| *byte == 0) && raw[10] == 0xff && raw[11] == 0xff;
    if mapped {
        return format_ipv4(&raw[12..16]);
    }
    let mut segments = [0u16; 8];
    for (index, segment) in segments.iter_mut().enumerate() {
        *segment = u16::from_be_bytes([raw[index * 2], raw[index * 2 + 1]]);
    }
    std::net::Ipv6Addr::from(segments).to_string()
}

fn to_offset(offset: usize) -> Option<u16> {
    u16::try_from(offset).ok()
}
