use std::net::{Ipv4Addr, Ipv6Addr};

use diting_cpp_sys::{call_dns, Reader, Writer};

use crate::build::{
    EcsOption, EdnsOption, OptBuilder, ParsedMessage, RData, ResourceRecord, SvcParam, SvcbRData,
};
use crate::message::Question;
use crate::response::{ChainKind, ChainTarget};

pub(super) fn call(opcode: u32, writer: &Writer) -> Option<Vec<u8>> {
    call_dns(opcode, &writer.data).ok()
}

pub(super) fn decode_u64(output: &[u8]) -> Option<u64> {
    let mut reader = Reader::new(output);
    let value = reader.u64()?;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(super) fn decode_text(output: &[u8]) -> Option<String> {
    let mut reader = Reader::new(output);
    let value = reader.text()?;
    if !reader.at_end() {
        return None;
    }
    Some(value)
}

pub(super) fn read_chain_target(reader: &mut Reader<'_>) -> Option<ChainTarget> {
    let domain = reader.text()?;
    let kind = ChainKind::from_code(reader.u8()?)?;
    Some(ChainTarget { domain, kind })
}

pub(super) fn write_svc_param(writer: &mut Writer, param: &SvcParam) {
    writer.u16(param.key);
    writer.bytes(&param.value);
}

pub(super) fn read_svc_param(reader: &mut Reader<'_>) -> Option<SvcParam> {
    let key = reader.u16()?;
    let value = reader.bytes()?.to_vec();
    Some(SvcParam { key, value })
}

pub(super) fn write_svcb(writer: &mut Writer, svcb: &SvcbRData) {
    writer.u16(svcb.priority);
    writer.text(&svcb.target);
    writer.list(&svcb.params, write_svc_param);
}

pub(super) fn read_svcb(reader: &mut Reader<'_>) -> Option<SvcbRData> {
    let priority = reader.u16()?;
    let target = reader.text()?;
    let params = reader.list(read_svc_param)?;
    Some(SvcbRData {
        priority,
        target,
        params,
    })
}

pub(super) fn write_rdata(writer: &mut Writer, rdata: &RData) {
    match rdata {
        RData::A(address) => {
            writer.u8(0);
            writer.bytes(&address.octets());
        }
        RData::Aaaa(address) => {
            writer.u8(1);
            writer.bytes(&address.octets());
        }
        RData::Cname(target) => {
            writer.u8(2);
            writer.text(target);
        }
        RData::Ptr(target) => {
            writer.u8(3);
            writer.text(target);
        }
        RData::Ns(target) => {
            writer.u8(4);
            writer.text(target);
        }
        RData::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            writer.u8(5);
            writer.text(mname);
            writer.text(rname);
            writer.u32(*serial);
            writer.u32(*refresh);
            writer.u32(*retry);
            writer.u32(*expire);
            writer.u32(*minimum);
        }
        RData::Mx {
            preference,
            exchange,
        } => {
            writer.u8(6);
            writer.u16(*preference);
            writer.text(exchange);
        }
        RData::Txt(strings) => {
            writer.u8(7);
            writer.list(strings, |writer, string| writer.bytes(string));
        }
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            writer.u8(8);
            writer.u16(*priority);
            writer.u16(*weight);
            writer.u16(*port);
            writer.text(target);
        }
        RData::Https(svcb) => {
            writer.u8(9);
            write_svcb(writer, svcb);
        }
        RData::Svcb(svcb) => {
            writer.u8(10);
            write_svcb(writer, svcb);
        }
        RData::Hinfo { cpu, os } => {
            writer.u8(11);
            writer.text(cpu);
            writer.text(os);
        }
        RData::Caa { flags, tag, value } => {
            writer.u8(12);
            writer.u8(*flags);
            writer.text(tag);
            writer.bytes(value);
        }
        RData::Naptr {
            order,
            preference,
            flags,
            services,
            regexp,
            replacement,
        } => {
            writer.u8(13);
            writer.u16(*order);
            writer.u16(*preference);
            writer.text(flags);
            writer.text(services);
            writer.text(regexp);
            writer.text(replacement);
        }
        RData::Raw(bytes) => {
            writer.u8(14);
            writer.bytes(bytes);
        }
    }
}

pub(super) fn read_rdata(reader: &mut Reader<'_>) -> Option<RData> {
    match reader.u8()? {
        0 => {
            let bytes = reader.bytes()?;
            let octets: [u8; 4] = bytes.try_into().ok()?;
            Some(RData::A(Ipv4Addr::from(octets)))
        }
        1 => {
            let bytes = reader.bytes()?;
            let octets: [u8; 16] = bytes.try_into().ok()?;
            Some(RData::Aaaa(Ipv6Addr::from(octets)))
        }
        2 => Some(RData::Cname(reader.text()?)),
        3 => Some(RData::Ptr(reader.text()?)),
        4 => Some(RData::Ns(reader.text()?)),
        5 => Some(RData::Soa {
            mname: reader.text()?,
            rname: reader.text()?,
            serial: reader.u32()?,
            refresh: reader.u32()?,
            retry: reader.u32()?,
            expire: reader.u32()?,
            minimum: reader.u32()?,
        }),
        6 => Some(RData::Mx {
            preference: reader.u16()?,
            exchange: reader.text()?,
        }),
        7 => Some(RData::Txt(
            reader.list(|reader| Some(reader.bytes()?.to_vec()))?,
        )),
        8 => Some(RData::Srv {
            priority: reader.u16()?,
            weight: reader.u16()?,
            port: reader.u16()?,
            target: reader.text()?,
        }),
        9 => Some(RData::Https(read_svcb(reader)?)),
        10 => Some(RData::Svcb(read_svcb(reader)?)),
        11 => Some(RData::Hinfo {
            cpu: reader.text()?,
            os: reader.text()?,
        }),
        12 => Some(RData::Caa {
            flags: reader.u8()?,
            tag: reader.text()?,
            value: reader.bytes()?.to_vec(),
        }),
        13 => Some(RData::Naptr {
            order: reader.u16()?,
            preference: reader.u16()?,
            flags: reader.text()?,
            services: reader.text()?,
            regexp: reader.text()?,
            replacement: reader.text()?,
        }),
        14 => Some(RData::Raw(reader.bytes()?.to_vec())),
        _ => None,
    }
}

pub(super) fn write_edns_option(writer: &mut Writer, option: &EdnsOption) {
    match option {
        EdnsOption::Ecs(ecs) => {
            writer.u8(0);
            writer.u16(ecs.family);
            writer.u8(ecs.source_prefix);
            writer.u8(ecs.scope_prefix);
            writer.bytes(&ecs.address);
        }
        EdnsOption::Ede(ede) => {
            writer.u8(1);
            writer.u16(ede.code);
            writer.text(&ede.text);
        }
        EdnsOption::Padding(data) => {
            writer.u8(2);
            writer.bytes(data);
        }
        EdnsOption::Nsid(data) => {
            writer.u8(3);
            writer.bytes(data);
        }
        EdnsOption::Cookie(data) => {
            writer.u8(4);
            writer.bytes(data);
        }
        EdnsOption::Unknown { code, data } => {
            writer.u8(5);
            writer.u16(*code);
            writer.bytes(data);
        }
    }
}

pub(super) fn read_edns_option(reader: &mut Reader<'_>) -> Option<EdnsOption> {
    match reader.u8()? {
        0 => Some(EdnsOption::Ecs(EcsOption {
            family: reader.u16()?,
            source_prefix: reader.u8()?,
            scope_prefix: reader.u8()?,
            address: reader.bytes()?.to_vec(),
        })),
        1 => Some(EdnsOption::Ede(crate::build::EdeOption {
            code: reader.u16()?,
            text: reader.text()?,
        })),
        2 => Some(EdnsOption::Padding(reader.bytes()?.to_vec())),
        3 => Some(EdnsOption::Nsid(reader.bytes()?.to_vec())),
        4 => Some(EdnsOption::Cookie(reader.bytes()?.to_vec())),
        5 => Some(EdnsOption::Unknown {
            code: reader.u16()?,
            data: reader.bytes()?.to_vec(),
        }),
        _ => None,
    }
}

pub(super) fn write_opt_builder(writer: &mut Writer, opt: &OptBuilder) {
    writer.u16(opt.udp_size);
    writer.u8(opt.ext_rcode);
    writer.u8(opt.version);
    writer.boolean(opt.do_bit);
    writer.u16(opt.z);
    writer.list(&opt.options, |writer, option| {
        write_edns_option(writer, option)
    });
}

pub(super) fn read_opt_builder(reader: &mut Reader<'_>) -> Option<OptBuilder> {
    Some(OptBuilder {
        udp_size: reader.u16()?,
        ext_rcode: reader.u8()?,
        version: reader.u8()?,
        do_bit: reader.boolean()?,
        z: reader.u16()?,
        options: reader.list(read_edns_option)?,
    })
}

pub(super) fn write_question(writer: &mut Writer, question: &Question) {
    writer.text(&question.name);
    writer.u16(question.qtype);
    writer.u16(question.qclass);
}

pub(super) fn read_question(reader: &mut Reader<'_>) -> Option<Question> {
    Some(Question {
        name: reader.text()?,
        qtype: reader.u16()?,
        qclass: reader.u16()?,
    })
}

pub(super) fn write_resource_record(writer: &mut Writer, record: &ResourceRecord) {
    writer.text(&record.name);
    writer.u16(record.rtype);
    writer.u16(record.class);
    writer.u32(record.ttl);
    write_rdata(writer, &record.rdata);
}

pub(super) fn read_resource_record(reader: &mut Reader<'_>) -> Option<ResourceRecord> {
    let name = reader.text()?;
    let rtype = reader.u16()?;
    let class = reader.u16()?;
    let ttl = reader.u32()?;
    let rdata = read_rdata(reader)?;
    Some(ResourceRecord {
        name,
        rtype,
        class,
        ttl,
        rdata,
    })
}

pub(super) fn write_parsed_message(writer: &mut Writer, message: &ParsedMessage) {
    writer.u16(message.id);
    writer.u16(message.flags);
    writer.list(&message.questions, |writer, question| {
        write_question(writer, question)
    });
    writer.list(&message.answers, |writer, record| {
        write_resource_record(writer, record)
    });
    writer.list(&message.authorities, |writer, record| {
        write_resource_record(writer, record)
    });
    writer.list(&message.additionals, |writer, record| {
        write_resource_record(writer, record)
    });
    writer.optional(message.opt.as_ref(), |writer, opt| {
        write_opt_builder(writer, opt)
    });
}

pub(super) fn read_parsed_message(reader: &mut Reader<'_>) -> Option<ParsedMessage> {
    let id = reader.u16()?;
    let flags = reader.u16()?;
    let questions = reader.list(read_question)?;
    let answers = reader.list(read_resource_record)?;
    let authorities = reader.list(read_resource_record)?;
    let additionals = reader.list(read_resource_record)?;
    let opt = reader.optional(read_opt_builder)?;
    Some(ParsedMessage {
        id,
        flags,
        questions,
        answers,
        authorities,
        additionals,
        opt,
    })
}
