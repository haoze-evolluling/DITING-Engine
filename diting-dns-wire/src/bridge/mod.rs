use diting_cpp_sys::{Reader, Writer};

mod codec;

use codec::*;

use std::collections::{HashMap, HashSet};

use crate::build::{
    EcsOption, EdnsOption, OptBuilder, OptInfo, ParsedMessage, RData, ResourceRecord, SvcParam,
};
use crate::chain::{AliasTarget, ResponseChain};
use crate::message::Question;
use crate::response::{ChainTarget, ResponseMeta};
use crate::{KeyParts, MessageHeader, QuestionKey, Record, RecordHeader};

const OP_READ_U16: u32 = 0;
const OP_READ_U32: u32 = 1;
const OP_READ_RECORD_HEADER: u32 = 2;
const OP_SECTION_CAPACITY: u32 = 3;
const OP_PARSE_HEADER: u32 = 4;
const OP_PARSE_QUESTION: u32 = 5;
const OP_READ_NAME: u32 = 6;
const OP_UNPACK_NAME: u32 = 7;
const OP_SKIP_NAME: u32 = 8;
const OP_SCAN_NAME_WIRE: u32 = 9;
const OP_PACK_NAME: u32 = 10;
const OP_PARSE_ANSWER_RECORDS: u32 = 11;
const OP_PARSE_RESPONSE: u32 = 12;
const OP_PATCH_RESPONSE: u32 = 13;
const OP_FORMAT_IPV4: u32 = 14;
const OP_FORMAT_IPV6: u32 = 15;
const OP_RESPONSE_CHAIN: u32 = 16;
const OP_ECH_PUBLIC_NAMES: u32 = 17;
const OP_QUESTION_KEY: u32 = 18;
const OP_WRITE_QUESTION_KEY: u32 = 19;
const OP_PARSE_OPT: u32 = 20;
const OP_PAD_TO_BLOCK: u32 = 21;
const OP_TRUNCATE_UDP: u32 = 22;
const OP_PARSE_RDATA: u32 = 23;
const OP_DECODE_SVC_PARAMS: u32 = 24;
const OP_RDATA_ENCODE: u32 = 25;
const OP_NAME_WRITER_NEW: u32 = 26;
const OP_NAME_WRITER_FREE: u32 = 27;
const OP_NAME_WRITER_CLEAR: u32 = 28;
const OP_NAME_WRITER_WRITE: u32 = 29;
const OP_NAME_WRITER_CLONE: u32 = 30;
const OP_NAME_WRITER_OFFSETS: u32 = 31;
const OP_ENCODE_NAME: u32 = 32;
const OP_OPT_ENCODE: u32 = 33;
const OP_EDNS_OPTION_ENCODE: u32 = 34;
const OP_MESSAGE_BUILDER_QUERY: u32 = 35;
const OP_MESSAGE_BUILDER_REPLY_TO: u32 = 36;
const OP_MESSAGE_BUILDER_FREE: u32 = 37;
const OP_MESSAGE_BUILDER_CLONE: u32 = 38;
const OP_MESSAGE_BUILDER_SET_ID: u32 = 39;
const OP_MESSAGE_BUILDER_SET_RCODE: u32 = 40;
pub(crate) const OP_MESSAGE_BUILDER_SET_AA: u32 = 41;
pub(crate) const OP_MESSAGE_BUILDER_SET_RA: u32 = 42;
pub(crate) const OP_MESSAGE_BUILDER_SET_TC: u32 = 43;
pub(crate) const OP_MESSAGE_BUILDER_SET_RD: u32 = 44;
pub(crate) const OP_MESSAGE_BUILDER_SET_AD: u32 = 45;
pub(crate) const OP_MESSAGE_BUILDER_SET_CD: u32 = 46;
pub(crate) const OP_MESSAGE_BUILDER_PUSH_ANSWER: u32 = 47;
pub(crate) const OP_MESSAGE_BUILDER_PUSH_AUTHORITY: u32 = 48;
pub(crate) const OP_MESSAGE_BUILDER_PUSH_ADDITIONAL: u32 = 49;
const OP_MESSAGE_BUILDER_WITH_OPT: u32 = 50;
const OP_MESSAGE_BUILDER_CLEAR_OPT: u32 = 51;
const OP_MESSAGE_BUILDER_FINISH: u32 = 52;
const OP_PARSED_MESSAGE_PARSE: u32 = 53;
const OP_PARSED_MESSAGE_TO_WIRE: u32 = 54;
const OP_PARSED_MESSAGE_TRUNCATE_TO: u32 = 55;
const OP_ECS_FROM_IP: u32 = 56;
const OP_SVC_PARAM_ALPN: u32 = 57;
#[allow(dead_code)]
const OP_ENCODE_MESSAGE: u32 = 58;
#[allow(dead_code)]
const OP_REACHABLE_NAMES: u32 = 59;
#[allow(dead_code)]
const OP_REACHABLE_TARGETS: u32 = 60;

fn write_bytes_opcode(opcode: u32, bytes: &[u8]) -> Option<Vec<u8>> {
    let mut writer = Writer::new();
    writer.bytes(bytes);
    call(opcode, &writer)
}

pub(crate) fn read_u16(wire: &[u8], offset: usize) -> Option<u16> {
    let mut writer = Writer::new();
    writer.bytes(wire);
    writer.u64(offset as u64);
    let output = call(OP_READ_U16, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| reader.u16())??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn read_u32(wire: &[u8], offset: usize) -> Option<u32> {
    let mut writer = Writer::new();
    writer.bytes(wire);
    writer.u64(offset as u64);
    let output = call(OP_READ_U32, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| reader.u32())??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn read_record_header(wire: &[u8], offset: usize) -> Option<RecordHeader> {
    let mut writer = Writer::new();
    writer.bytes(wire);
    writer.u64(offset as u64);
    let output = call(OP_READ_RECORD_HEADER, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| {
        Some(RecordHeader {
            rrtype: reader.u16()?,
            class: reader.u16()?,
            ttl: reader.u32()?,
            rd_length: reader.u64()? as usize,
        })
    })??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn section_capacity(count: u16, remaining: usize, min_element_len: usize) -> usize {
    let mut writer = Writer::new();
    writer.u16(count);
    writer.u64(remaining as u64);
    writer.u64(min_element_len as u64);
    call(OP_SECTION_CAPACITY, &writer)
        .and_then(|output| decode_u64(&output))
        .unwrap_or(0) as usize
}

pub(crate) fn parse_header(wire: &[u8]) -> Option<MessageHeader> {
    let output = write_bytes_opcode(OP_PARSE_HEADER, wire)?;
    let mut reader = Reader::new(&output);
    let header = reader.optional(|reader| {
        Some(MessageHeader {
            id: reader.u16()?,
            flags: reader.u16()?,
            question_count: reader.u16()?,
            answer_count: reader.u16()?,
            authority_count: reader.u16()?,
            additional_count: reader.u16()?,
        })
    })??;
    if !reader.at_end() {
        return None;
    }
    Some(header)
}

pub(crate) fn parse_question(
    wire: &[u8],
    offset: usize,
    strict: bool,
) -> Option<(Question, usize)> {
    let mut writer = Writer::new();
    writer.bytes(wire);
    writer.u64(offset as u64);
    writer.u8(u8::from(strict));
    let output = call(OP_PARSE_QUESTION, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| {
        let question = read_question(reader)?;
        let end = reader.u64()? as usize;
        Some((question, end))
    })??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

fn parse_name_opcode(
    opcode: u32,
    wire: &[u8],
    start: usize,
    limit: usize,
) -> Option<(String, usize)> {
    let mut writer = Writer::new();
    writer.bytes(wire);
    writer.u64(start as u64);
    writer.u64(limit as u64);
    let output = call(opcode, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| {
        let name = reader.text()?;
        let end = reader.u64()? as usize;
        Some((name, end))
    })??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn read_name(wire: &[u8], start: usize, limit: usize) -> Option<(String, usize)> {
    parse_name_opcode(OP_READ_NAME, wire, start, limit)
}

pub(crate) fn unpack_name(wire: &[u8], start: usize, limit: usize) -> Option<(String, usize)> {
    parse_name_opcode(OP_UNPACK_NAME, wire, start, limit)
}

pub(crate) fn skip_name(wire: &[u8], start: usize, limit: usize) -> Option<usize> {
    let mut writer = Writer::new();
    writer.bytes(wire);
    writer.u64(start as u64);
    writer.u64(limit as u64);
    let output = call(OP_SKIP_NAME, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| reader.u64())??;
    if !reader.at_end() {
        return None;
    }
    Some(value as usize)
}

pub(crate) fn scan_name_wire(wire: &[u8], start: usize) -> Option<usize> {
    let mut writer = Writer::new();
    writer.bytes(wire);
    writer.u64(start as u64);
    let output = call(OP_SCAN_NAME_WIRE, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| reader.u64())??;
    if !reader.at_end() {
        return None;
    }
    Some(value as usize)
}

pub(crate) fn pack_name(name: &str) -> (bool, Vec<u8>) {
    let mut writer = Writer::new();
    writer.text(name);
    let Some(output) = call(OP_PACK_NAME, &writer) else {
        return (false, Vec::new());
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| {
        let ok = reader.boolean()?;
        let bytes = reader.bytes()?;
        if !reader.at_end() {
            return None;
        }
        Some((ok, bytes.to_vec()))
    })();
    parsed.unwrap_or((false, Vec::new()))
}

pub(crate) fn parse_answer_records(wire: &[u8]) -> Option<Vec<Record>> {
    let output = write_bytes_opcode(OP_PARSE_ANSWER_RECORDS, wire)?;
    let mut reader = Reader::new(&output);
    let records = reader.optional(|reader| {
        reader.list(|reader| {
            Some(Record {
                name: reader.text()?,
                rrtype: reader.u16()?,
                class: reader.u16()?,
                ttl: reader.u32()?,
                rdata: reader.bytes()?.to_vec(),
            })
        })
    })??;
    if !reader.at_end() {
        return None;
    }
    Some(records)
}

pub(crate) fn parse_response(wire: &[u8]) -> Option<ResponseMeta> {
    let output = write_bytes_opcode(OP_PARSE_RESPONSE, wire)?;
    let mut reader = Reader::new(&output);
    let meta = reader.optional(|reader| {
        Some(ResponseMeta {
            truncated: reader.boolean()?,
            rcode: reader.u8()?,
            answer_count: reader.u16()?,
            min_ttl: reader.optional(|reader| reader.u32())?,
            negative_ttl: reader.optional(|reader| reader.u32())?,
            answer_ttl_offsets: reader.list(|reader| reader.u16())?,
            authority_ttl_offsets: reader.list(|reader| reader.u16())?,
            chain_targets: reader.list(read_chain_target)?,
            ips: reader.list(|reader| reader.text())?,
            resolved_ips: reader.text()?,
            blocked: reader.boolean()?,
            has_ipv6_hints: reader.boolean()?,
        })
    })??;
    if !reader.at_end() {
        return None;
    }
    Some(meta)
}

pub(crate) fn patch_response(
    wire: &[u8],
    offsets: &[u16],
    query_id: u16,
    ttl: u32,
) -> Option<Vec<u8>> {
    let mut writer = Writer::new();
    writer.bytes(wire);
    writer.list(offsets, |writer, offset| writer.u16(*offset));
    writer.u16(query_id);
    writer.u32(ttl);
    let output = call(OP_PATCH_RESPONSE, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| Some(reader.bytes()?.to_vec()))??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn format_ipv4(bytes: &[u8]) -> String {
    write_bytes_opcode(OP_FORMAT_IPV4, bytes)
        .and_then(|output| decode_text(&output))
        .unwrap_or_default()
}

pub(crate) fn format_ipv6(bytes: &[u8]) -> String {
    write_bytes_opcode(OP_FORMAT_IPV6, bytes)
        .and_then(|output| decode_text(&output))
        .unwrap_or_default()
}

pub(crate) fn response_chain(wire: &[u8]) -> Option<ResponseChain> {
    let output = write_bytes_opcode(OP_RESPONSE_CHAIN, wire)?;
    let mut reader = Reader::new(&output);
    let chain = reader.optional(|reader| {
        Some(ResponseChain {
            qnames: reader.list(|reader| reader.text())?,
            qtypes: reader.list(|reader| reader.u16())?,
            targets: reader.list(read_chain_target)?,
            addrs: reader.list(|reader| reader.text())?,
            complete: reader.boolean()?,
        })
    })??;
    if !reader.at_end() {
        return None;
    }
    Some(chain)
}

pub(crate) fn ech_public_names(value: &[u8]) -> Vec<String> {
    write_bytes_opcode(OP_ECH_PUBLIC_NAMES, value)
        .and_then(|output| {
            let mut reader = Reader::new(&output);
            let names = reader.list(|reader| reader.text())?;
            reader.at_end().then_some(names)
        })
        .unwrap_or_default()
}

pub(crate) fn question_key(wire: &[u8]) -> Option<QuestionKey> {
    let output = write_bytes_opcode(OP_QUESTION_KEY, wire)?;
    let mut reader = Reader::new(&output);
    let key = reader.optional(|reader| {
        Some(QuestionKey {
            key: reader.bytes()?.to_vec(),
            name_len: reader.u64()? as usize,
            qtype: reader.u16()?,
            qclass: reader.u16()?,
        })
    })??;
    if !reader.at_end() {
        return None;
    }
    Some(key)
}

pub(crate) fn write_question_key(wire: &[u8], key_cap: usize) -> Option<(KeyParts, Vec<u8>)> {
    let mut writer = Writer::new();
    writer.bytes(wire);
    writer.u64(key_cap as u64);
    let output = call(OP_WRITE_QUESTION_KEY, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| {
        let key_len = reader.u64()? as usize;
        let name_len = reader.u64()? as usize;
        let qtype = reader.u16()?;
        let qclass = reader.u16()?;
        let key = reader.bytes()?.to_vec();
        Some((
            KeyParts {
                key_len,
                name_len,
                qtype,
                qclass,
            },
            key,
        ))
    })??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn parse_opt(wire: &[u8]) -> Option<OptInfo> {
    let output = write_bytes_opcode(OP_PARSE_OPT, wire)?;
    let mut reader = Reader::new(&output);
    let info = reader.optional(|reader| {
        Some(OptInfo {
            udp_size: reader.u16()?,
            ext_rcode: reader.u8()?,
            version: reader.u8()?,
            do_bit: reader.boolean()?,
            z: reader.u16()?,
            options: reader.list(read_edns_option)?,
        })
    })??;
    if !reader.at_end() {
        return None;
    }
    Some(info)
}

pub(crate) fn pad_to_block(message: &[u8], block: usize) -> (bool, Vec<u8>) {
    mutate_message(OP_PAD_TO_BLOCK, message, block)
}

pub(crate) fn truncate_udp(message: &[u8], max: usize) -> (bool, Vec<u8>) {
    mutate_message(OP_TRUNCATE_UDP, message, max)
}

fn mutate_message(opcode: u32, message: &[u8], parameter: usize) -> (bool, Vec<u8>) {
    let mut writer = Writer::new();
    writer.bytes(message);
    writer.u64(parameter as u64);
    let Some(output) = call(opcode, &writer) else {
        return (false, message.to_vec());
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| {
        let changed = reader.boolean()?;
        let bytes = reader.bytes()?;
        if !reader.at_end() {
            return None;
        }
        Some((changed, bytes.to_vec()))
    })();
    parsed.unwrap_or((false, message.to_vec()))
}

pub(crate) fn parse_rdata(wire: &[u8], start: usize, rdlength: usize, rtype: u16) -> Option<RData> {
    let mut writer = Writer::new();
    writer.bytes(wire);
    writer.u64(start as u64);
    writer.u64(rdlength as u64);
    writer.u16(rtype);
    let output = call(OP_PARSE_RDATA, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(read_rdata)??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn decode_svc_params(bytes: &[u8]) -> Option<Vec<SvcParam>> {
    let output = write_bytes_opcode(OP_DECODE_SVC_PARAMS, bytes)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| reader.list(read_svc_param))??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn rdata_encode(rdata: &RData, handle: u64, base_len: usize) -> (bool, Vec<u8>) {
    let mut writer = Writer::new();
    write_rdata(&mut writer, rdata);
    writer.u64(handle);
    writer.u64(base_len as u64);
    let Some(output) = call(OP_RDATA_ENCODE, &writer) else {
        return (false, Vec::new());
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| {
        let ok = reader.boolean()?;
        let suffix = reader.bytes()?;
        if !reader.at_end() {
            return None;
        }
        Some((ok, suffix.to_vec()))
    })();
    parsed.unwrap_or((false, Vec::new()))
}

pub(crate) fn name_writer_new() -> u64 {
    call(OP_NAME_WRITER_NEW, &Writer::new())
        .and_then(|output| decode_u64(&output))
        .unwrap_or(0)
}

pub(crate) fn name_writer_free(handle: u64) {
    if handle == 0 {
        return;
    }
    let mut writer = Writer::new();
    writer.u64(handle);
    let _ = call(OP_NAME_WRITER_FREE, &writer);
}

pub(crate) fn name_writer_clear(handle: u64) {
    if handle == 0 {
        return;
    }
    let mut writer = Writer::new();
    writer.u64(handle);
    let _ = call(OP_NAME_WRITER_CLEAR, &writer);
}

pub(crate) fn name_writer_clone(handle: u64) -> u64 {
    if handle == 0 {
        return 0;
    }
    let mut writer = Writer::new();
    writer.u64(handle);
    call(OP_NAME_WRITER_CLONE, &writer)
        .and_then(|output| decode_u64(&output))
        .unwrap_or(0)
}

pub(crate) fn name_writer_offsets(handle: u64) -> HashMap<Vec<u8>, u16> {
    let mut offsets = HashMap::new();
    if handle == 0 {
        return offsets;
    }
    let mut writer = Writer::new();
    writer.u64(handle);
    let Some(output) = call(OP_NAME_WRITER_OFFSETS, &writer) else {
        return offsets;
    };
    let mut reader = Reader::new(&output);
    let parsed = reader.list(|reader| Some((reader.bytes()?.to_vec(), reader.u16()?)));
    if let Some(values) = parsed {
        if reader.at_end() {
            for (key, offset) in values {
                offsets.insert(key, offset);
            }
        }
    }
    offsets
}

pub(crate) fn name_writer_write(handle: u64, base_len: usize, name: &str) -> (bool, Vec<u8>) {
    let mut writer = Writer::new();
    writer.u64(handle);
    writer.u64(base_len as u64);
    writer.text(name);
    let Some(output) = call(OP_NAME_WRITER_WRITE, &writer) else {
        return (false, Vec::new());
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| {
        let ok = reader.boolean()?;
        let suffix = reader.bytes()?;
        if !reader.at_end() {
            return None;
        }
        Some((ok, suffix.to_vec()))
    })();
    parsed.unwrap_or((false, Vec::new()))
}

pub(crate) fn encode_name(base_len: usize, name: &str) -> (bool, Vec<u8>) {
    let mut writer = Writer::new();
    writer.u64(base_len as u64);
    writer.text(name);
    let Some(output) = call(OP_ENCODE_NAME, &writer) else {
        return (false, Vec::new());
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| {
        let ok = reader.boolean()?;
        let suffix = reader.bytes()?;
        if !reader.at_end() {
            return None;
        }
        Some((ok, suffix.to_vec()))
    })();
    parsed.unwrap_or((false, Vec::new()))
}

pub(crate) fn opt_encode(opt: &OptBuilder, base_len: usize) -> (bool, Vec<u8>) {
    let mut writer = Writer::new();
    write_opt_builder(&mut writer, opt);
    writer.u64(base_len as u64);
    let Some(output) = call(OP_OPT_ENCODE, &writer) else {
        return (false, Vec::new());
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| {
        let ok = reader.boolean()?;
        let suffix = reader.bytes()?;
        if !reader.at_end() {
            return None;
        }
        Some((ok, suffix.to_vec()))
    })();
    parsed.unwrap_or((false, Vec::new()))
}

pub(crate) fn edns_option_encode(option: &EdnsOption, base_len: usize) -> (bool, Vec<u8>) {
    let mut writer = Writer::new();
    write_edns_option(&mut writer, option);
    writer.u64(base_len as u64);
    let Some(output) = call(OP_EDNS_OPTION_ENCODE, &writer) else {
        return (false, Vec::new());
    };
    let mut reader = Reader::new(&output);
    let parsed = (|| {
        let ok = reader.boolean()?;
        let suffix = reader.bytes()?;
        if !reader.at_end() {
            return None;
        }
        Some((ok, suffix.to_vec()))
    })();
    parsed.unwrap_or((false, Vec::new()))
}

pub(crate) fn message_builder_query(name: &str, qtype: u16, qclass: u16) -> u64 {
    let mut writer = Writer::new();
    writer.text(name);
    writer.u16(qtype);
    writer.u16(qclass);
    call(OP_MESSAGE_BUILDER_QUERY, &writer)
        .and_then(|output| decode_u64(&output))
        .unwrap_or(0)
}

pub(crate) fn message_builder_reply_to(query: &[u8]) -> Option<u64> {
    let output = write_bytes_opcode(OP_MESSAGE_BUILDER_REPLY_TO, query)?;
    let mut reader = Reader::new(&output);
    let handle = reader.optional(|reader| reader.u64())??;
    if !reader.at_end() || handle == 0 {
        return None;
    }
    Some(handle)
}

pub(crate) fn message_builder_free(handle: u64) {
    if handle == 0 {
        return;
    }
    let mut writer = Writer::new();
    writer.u64(handle);
    let _ = call(OP_MESSAGE_BUILDER_FREE, &writer);
}

pub(crate) fn message_builder_clone(handle: u64) -> u64 {
    if handle == 0 {
        return 0;
    }
    let mut writer = Writer::new();
    writer.u64(handle);
    call(OP_MESSAGE_BUILDER_CLONE, &writer)
        .and_then(|output| decode_u64(&output))
        .unwrap_or(0)
}

fn builder_simple(opcode: u32, handle: u64) {
    let mut writer = Writer::new();
    writer.u64(handle);
    let _ = call(opcode, &writer);
}

pub(crate) fn message_builder_set_id(handle: u64, value: u16) {
    let mut writer = Writer::new();
    writer.u64(handle);
    writer.u16(value);
    let _ = call(OP_MESSAGE_BUILDER_SET_ID, &writer);
}

pub(crate) fn message_builder_set_rcode(handle: u64, value: u8) {
    let mut writer = Writer::new();
    writer.u64(handle);
    writer.u8(value);
    let _ = call(OP_MESSAGE_BUILDER_SET_RCODE, &writer);
}

pub(crate) fn message_builder_set_flag(handle: u64, opcode: u32, value: bool) {
    let mut writer = Writer::new();
    writer.u64(handle);
    writer.boolean(value);
    let _ = call(opcode, &writer);
}

pub(crate) fn message_builder_push_record(handle: u64, opcode: u32, record: &ResourceRecord) {
    let mut writer = Writer::new();
    writer.u64(handle);
    write_resource_record(&mut writer, record);
    let _ = call(opcode, &writer);
}

pub(crate) fn message_builder_with_opt(handle: u64, opt: &OptBuilder) {
    let mut writer = Writer::new();
    writer.u64(handle);
    write_opt_builder(&mut writer, opt);
    let _ = call(OP_MESSAGE_BUILDER_WITH_OPT, &writer);
}

pub(crate) fn message_builder_clear_opt(handle: u64) {
    builder_simple(OP_MESSAGE_BUILDER_CLEAR_OPT, handle);
}

pub(crate) fn message_builder_finish(handle: u64) -> Option<Vec<u8>> {
    let mut writer = Writer::new();
    writer.u64(handle);
    let output = call(OP_MESSAGE_BUILDER_FINISH, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| Some(reader.bytes()?.to_vec()))??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn parsed_message_parse(wire: &[u8]) -> Option<ParsedMessage> {
    let output = write_bytes_opcode(OP_PARSED_MESSAGE_PARSE, wire)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(read_parsed_message)??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn parsed_message_to_wire(message: &ParsedMessage) -> Option<Vec<u8>> {
    let mut writer = Writer::new();
    write_parsed_message(&mut writer, message);
    let output = call(OP_PARSED_MESSAGE_TO_WIRE, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| Some(reader.bytes()?.to_vec()))??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(crate) fn parsed_message_truncate_to(
    message: &ParsedMessage,
    max: usize,
) -> Option<(bool, ParsedMessage)> {
    let mut writer = Writer::new();
    write_parsed_message(&mut writer, message);
    writer.u64(max as u64);
    let output = call(OP_PARSED_MESSAGE_TRUNCATE_TO, &writer)?;
    let mut reader = Reader::new(&output);
    let changed = reader.boolean()?;
    let updated = read_parsed_message(&mut reader)?;
    if !reader.at_end() {
        return None;
    }
    Some((changed, updated))
}

pub(crate) fn ecs_from_ip(family: u8, octets: &[u8], source: u8, scope: u8) -> Option<EcsOption> {
    let mut writer = Writer::new();
    writer.u8(family);
    writer.bytes(octets);
    writer.u8(source);
    writer.u8(scope);
    let output = call(OP_ECS_FROM_IP, &writer)?;
    let mut reader = Reader::new(&output);
    let option = EcsOption {
        family: reader.u16()?,
        source_prefix: reader.u8()?,
        scope_prefix: reader.u8()?,
        address: reader.bytes()?.to_vec(),
    };
    if !reader.at_end() {
        return None;
    }
    Some(option)
}

pub(crate) fn svc_param_alpn(protocols: &[&str]) -> Result<SvcParam, usize> {
    let mut writer = Writer::new();
    writer.u32(protocols.len() as u32);
    for protocol in protocols {
        writer.text(protocol);
    }
    let Some(output) = call(OP_SVC_PARAM_ALPN, &writer) else {
        return Err(0);
    };
    let mut reader = Reader::new(&output);
    match reader.u8() {
        Some(0) => read_svc_param(&mut reader)
            .filter(|_| reader.at_end())
            .ok_or(0),
        Some(1) => Err(reader.u64().unwrap_or(0) as usize),
        _ => Err(0),
    }
}

#[allow(dead_code)]
pub(crate) fn encode_message(
    id: u16,
    flags: u16,
    questions: &[Question],
    answers: &[ResourceRecord],
    authorities: &[ResourceRecord],
    additionals: &[ResourceRecord],
    opt: Option<&OptBuilder>,
) -> Option<Vec<u8>> {
    let mut writer = Writer::new();
    writer.u16(id);
    writer.u16(flags);
    writer.list(questions, |writer, question| {
        write_question(writer, question)
    });
    writer.list(answers, |writer, record| {
        write_resource_record(writer, record)
    });
    writer.list(authorities, |writer, record| {
        write_resource_record(writer, record)
    });
    writer.list(additionals, |writer, record| {
        write_resource_record(writer, record)
    });
    writer.optional(opt, write_opt_builder);
    let output = call(OP_ENCODE_MESSAGE, &writer)?;
    let mut reader = Reader::new(&output);
    let value = reader.optional(|reader| Some(reader.bytes()?.to_vec()))??;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

#[allow(dead_code)]
fn write_alias_targets(writer: &mut Writer, targets: &[AliasTarget]) {
    writer.list(targets, |writer, target| {
        writer.text(&target.owner);
        writer.text(&target.name);
        writer.u8(target.kind.code());
        writer.boolean(target.dname);
    });
}

#[allow(dead_code)]
pub(crate) fn reachable_names(qnames: &[String], targets: &[AliasTarget]) -> HashSet<String> {
    let mut writer = Writer::new();
    writer.list(qnames, |writer, qname| writer.text(qname));
    write_alias_targets(&mut writer, targets);
    let Some(output) = call(OP_REACHABLE_NAMES, &writer) else {
        return HashSet::new();
    };
    let mut reader = Reader::new(&output);
    let names = reader.list(|reader| reader.text());
    match names {
        Some(values) if reader.at_end() => values.into_iter().collect(),
        _ => HashSet::new(),
    }
}

#[allow(dead_code)]
pub(crate) fn reachable_targets(qnames: &[String], targets: &[AliasTarget]) -> Vec<ChainTarget> {
    let mut writer = Writer::new();
    writer.list(qnames, |writer, qname| writer.text(qname));
    write_alias_targets(&mut writer, targets);
    let Some(output) = call(OP_REACHABLE_TARGETS, &writer) else {
        return Vec::new();
    };
    let mut reader = Reader::new(&output);
    let values = reader.list(read_chain_target);
    match values {
        Some(values) if reader.at_end() => values,
        _ => Vec::new(),
    }
}
