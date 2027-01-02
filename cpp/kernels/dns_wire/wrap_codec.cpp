#include "kernels/dns_wire/wrap_codec.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace diting::dns_wire::wrap {
namespace {

void write_svcb(Writer& out, const SvcbRData& value) {
    out.u16(value.priority);
    out.text(value.target);
    out.list(value.params.size(), [&](Writer& writer, size_t index) {
        const auto& param = value.params[index];
        writer.u16(param.key);
        writer.bytes(param.value);
    });
}

bool read_svcb(Reader& in, SvcbRData& value) {
    const auto priority = in.u16();
    const auto target = in.text();
    if (!priority.has_value() || !target.has_value()) {
        return false;
    }
    value.priority = *priority;
    value.target = std::move(*target);
    value.params.clear();
    size_t count = 0;
    if (!in.list(count, 6)) {
        return false;
    }
    value.params.reserve(count);
    for (size_t index = 0; index < count; ++index) {
        const auto key = in.u16();
        const auto bytes = in.bytes();
        if (!key.has_value() || !bytes.has_value()) {
            return false;
        }
        value.params.push_back(SvcParam{*key, std::vector<uint8_t>(bytes->begin(), bytes->end())});
    }
    return true;
}

void write_option_bytes(Writer& out, std::span<const uint8_t> data) {
    out.bytes(data);
}

bool read_option_bytes(Reader& in, std::vector<uint8_t>& data) {
    const auto bytes = in.bytes();
    if (!bytes.has_value()) {
        return false;
    }
    data.assign(bytes->begin(), bytes->end());
    return true;
}

}  // namespace

void write_rdata(Writer& out, const RData& value) {
    const auto& variant = value.value();
    if (const auto* a = std::get_if<AData>(&variant); a != nullptr) {
        out.u8(0);
        out.bytes(a->address.octets);
    } else if (const auto* aaaa = std::get_if<AaaaData>(&variant); aaaa != nullptr) {
        out.u8(1);
        out.bytes(aaaa->address.octets);
    } else if (const auto* cname = std::get_if<CnameData>(&variant); cname != nullptr) {
        out.u8(2);
        out.text(cname->target);
    } else if (const auto* ptr = std::get_if<PtrData>(&variant); ptr != nullptr) {
        out.u8(3);
        out.text(ptr->target);
    } else if (const auto* ns = std::get_if<NsData>(&variant); ns != nullptr) {
        out.u8(4);
        out.text(ns->target);
    } else if (const auto* soa = std::get_if<SoaData>(&variant); soa != nullptr) {
        out.u8(5);
        out.text(soa->mname);
        out.text(soa->rname);
        out.u32(soa->serial);
        out.u32(soa->refresh);
        out.u32(soa->retry);
        out.u32(soa->expire);
        out.u32(soa->minimum);
    } else if (const auto* mx = std::get_if<MxData>(&variant); mx != nullptr) {
        out.u8(6);
        out.u16(mx->preference);
        out.text(mx->exchange);
    } else if (const auto* txt = std::get_if<TxtData>(&variant); txt != nullptr) {
        out.u8(7);
        out.list(txt->strings.size(), [&](Writer& writer, size_t index) {
            writer.bytes(txt->strings[index]);
        });
    } else if (const auto* srv = std::get_if<SrvData>(&variant); srv != nullptr) {
        out.u8(8);
        out.u16(srv->priority);
        out.u16(srv->weight);
        out.u16(srv->port);
        out.text(srv->target);
    } else if (const auto* https = std::get_if<HttpsData>(&variant); https != nullptr) {
        out.u8(9);
        write_svcb(out, https->data);
    } else if (const auto* svcb = std::get_if<SvcbData>(&variant); svcb != nullptr) {
        out.u8(10);
        write_svcb(out, svcb->data);
    } else if (const auto* hinfo = std::get_if<HinfoData>(&variant); hinfo != nullptr) {
        out.u8(11);
        out.text(hinfo->cpu);
        out.text(hinfo->os);
    } else if (const auto* caa = std::get_if<CaaData>(&variant); caa != nullptr) {
        out.u8(12);
        out.u8(caa->flags);
        out.text(caa->tag);
        out.bytes(caa->value);
    } else if (const auto* naptr = std::get_if<NaptrData>(&variant); naptr != nullptr) {
        out.u8(13);
        out.u16(naptr->order);
        out.u16(naptr->preference);
        out.text(naptr->flags);
        out.text(naptr->services);
        out.text(naptr->regexp);
        out.text(naptr->replacement);
    } else if (const auto* raw = std::get_if<RawData>(&variant); raw != nullptr) {
        out.u8(14);
        out.bytes(raw->bytes);
    } else {
        out.u8(14);
        out.bytes({});
    }
}

bool read_rdata(Reader& in, RData& value) {
    const auto tag = in.u8();
    if (!tag.has_value()) {
        return false;
    }
    switch (*tag) {
        case 0: {
            const auto bytes = in.bytes();
            if (!bytes.has_value() || bytes->size() != 4) {
                return false;
            }
            ip::V4 address;
            for (size_t index = 0; index < 4; ++index) {
                address.octets[index] = (*bytes)[index];
            }
            value = RData::a(address);
            return true;
        }
        case 1: {
            const auto bytes = in.bytes();
            if (!bytes.has_value() || bytes->size() != 16) {
                return false;
            }
            ip::V6 address;
            for (size_t index = 0; index < 16; ++index) {
                address.octets[index] = (*bytes)[index];
            }
            value = RData::aaaa(address);
            return true;
        }
        case 2: {
            const auto target = in.text();
            if (!target.has_value()) {
                return false;
            }
            value = RData::cname(std::move(*target));
            return true;
        }
        case 3: {
            const auto target = in.text();
            if (!target.has_value()) {
                return false;
            }
            value = RData::ptr(std::move(*target));
            return true;
        }
        case 4: {
            const auto target = in.text();
            if (!target.has_value()) {
                return false;
            }
            value = RData::ns(std::move(*target));
            return true;
        }
        case 5: {
            SoaData soa;
            const auto mname = in.text();
            const auto rname = in.text();
            const auto serial = in.u32();
            const auto refresh = in.u32();
            const auto retry = in.u32();
            const auto expire = in.u32();
            const auto minimum = in.u32();
            if (!mname.has_value() || !rname.has_value() || !serial.has_value() ||
                !refresh.has_value() || !retry.has_value() || !expire.has_value() ||
                !minimum.has_value()) {
                return false;
            }
            soa.mname = std::move(*mname);
            soa.rname = std::move(*rname);
            soa.serial = *serial;
            soa.refresh = *refresh;
            soa.retry = *retry;
            soa.expire = *expire;
            soa.minimum = *minimum;
            value = RData(soa);
            return true;
        }
        case 6: {
            const auto preference = in.u16();
            const auto exchange = in.text();
            if (!preference.has_value() || !exchange.has_value()) {
                return false;
            }
            value = RData(MxData{*preference, std::move(*exchange)});
            return true;
        }
        case 7: {
            size_t count = 0;
            if (!in.list(count, 4)) {
                return false;
            }
            std::vector<std::vector<uint8_t>> strings;
            strings.reserve(count);
            for (size_t index = 0; index < count; ++index) {
                const auto bytes = in.bytes();
                if (!bytes.has_value()) {
                    return false;
                }
                strings.emplace_back(bytes->begin(), bytes->end());
            }
            value = RData::txt(std::move(strings));
            return true;
        }
        case 8: {
            const auto priority = in.u16();
            const auto weight = in.u16();
            const auto port = in.u16();
            const auto target = in.text();
            if (!priority.has_value() || !weight.has_value() || !port.has_value() ||
                !target.has_value()) {
                return false;
            }
            value = RData(SrvData{*priority, *weight, *port, std::move(*target)});
            return true;
        }
        case 9:
        case 10: {
            SvcbRData svcb;
            if (!read_svcb(in, svcb)) {
                return false;
            }
            if (*tag == 9) {
                value = RData(HttpsData{std::move(svcb)});
            } else {
                value = RData(SvcbData{std::move(svcb)});
            }
            return true;
        }
        case 11: {
            const auto cpu = in.text();
            const auto os = in.text();
            if (!cpu.has_value() || !os.has_value()) {
                return false;
            }
            value = RData(HinfoData{std::move(*cpu), std::move(*os)});
            return true;
        }
        case 12: {
            const auto flags = in.u8();
            const auto tag_text = in.text();
            const auto bytes = in.bytes();
            if (!flags.has_value() || !tag_text.has_value() || !bytes.has_value()) {
                return false;
            }
            value = RData(CaaData{*flags, std::move(*tag_text),
                                  std::vector<uint8_t>(bytes->begin(), bytes->end())});
            return true;
        }
        case 13: {
            const auto order = in.u16();
            const auto preference = in.u16();
            const auto flags = in.text();
            const auto services = in.text();
            const auto regexp = in.text();
            const auto replacement = in.text();
            if (!order.has_value() || !preference.has_value() || !flags.has_value() ||
                !services.has_value() || !regexp.has_value() || !replacement.has_value()) {
                return false;
            }
            value = RData(NaptrData{*order, *preference, std::move(*flags), std::move(*services),
                                    std::move(*regexp), std::move(*replacement)});
            return true;
        }
        case 14: {
            const auto bytes = in.bytes();
            if (!bytes.has_value()) {
                return false;
            }
            value = RData::raw(std::vector<uint8_t>(bytes->begin(), bytes->end()));
            return true;
        }
        default:
            return false;
    }
}

void write_edns_option(Writer& out, const EdnsOption& value) {
    const auto& variant = value.value();
    if (const auto* ecs = std::get_if<EcsOption>(&variant); ecs != nullptr) {
        out.u8(0);
        out.u16(ecs->family);
        out.u8(ecs->source_prefix);
        out.u8(ecs->scope_prefix);
        out.bytes(ecs->address);
    } else if (const auto* ede = std::get_if<EdeOption>(&variant); ede != nullptr) {
        out.u8(1);
        out.u16(ede->code);
        out.text(ede->text);
    } else if (const auto* padding = std::get_if<PaddingOption>(&variant); padding != nullptr) {
        out.u8(2);
        write_option_bytes(out, padding->data);
    } else if (const auto* nsid = std::get_if<NsidOption>(&variant); nsid != nullptr) {
        out.u8(3);
        write_option_bytes(out, nsid->data);
    } else if (const auto* cookie = std::get_if<CookieOption>(&variant); cookie != nullptr) {
        out.u8(4);
        write_option_bytes(out, cookie->data);
    } else if (const auto* unknown = std::get_if<UnknownOption>(&variant); unknown != nullptr) {
        out.u8(5);
        out.u16(unknown->code);
        write_option_bytes(out, unknown->data);
    } else {
        out.u8(5);
        out.u16(0);
        out.bytes({});
    }
}

bool read_edns_option(Reader& in, EdnsOption& value) {
    const auto tag = in.u8();
    if (!tag.has_value()) {
        return false;
    }
    switch (*tag) {
        case 0: {
            const auto family = in.u16();
            const auto source = in.u8();
            const auto scope = in.u8();
            const auto bytes = in.bytes();
            if (!family.has_value() || !source.has_value() || !scope.has_value() ||
                !bytes.has_value()) {
                return false;
            }
            value = EdnsOption::ecs(EcsOption{*family, *source, *scope,
                                              std::vector<uint8_t>(bytes->begin(), bytes->end())});
            return true;
        }
        case 1: {
            const auto code = in.u16();
            const auto text = in.text();
            if (!code.has_value() || !text.has_value()) {
                return false;
            }
            value = EdnsOption::ede(EdeOption{*code, std::move(*text)});
            return true;
        }
        case 2: {
            std::vector<uint8_t> data;
            if (!read_option_bytes(in, data)) {
                return false;
            }
            value = EdnsOption::padding(std::move(data));
            return true;
        }
        case 3: {
            std::vector<uint8_t> data;
            if (!read_option_bytes(in, data)) {
                return false;
            }
            value = EdnsOption::nsid(std::move(data));
            return true;
        }
        case 4: {
            std::vector<uint8_t> data;
            if (!read_option_bytes(in, data)) {
                return false;
            }
            value = EdnsOption::cookie(std::move(data));
            return true;
        }
        case 5: {
            const auto code = in.u16();
            const auto bytes = in.bytes();
            if (!code.has_value() || !bytes.has_value()) {
                return false;
            }
            value = EdnsOption::unknown(*code, std::vector<uint8_t>(bytes->begin(), bytes->end()));
            return true;
        }
        default:
            return false;
    }
}

void write_opt_builder(Writer& out, const OptBuilder& value) {
    out.u16(value.udp_size);
    out.u8(value.ext_rcode);
    out.u8(value.version);
    out.boolean(value.do_bit);
    out.u16(value.z);
    out.list(value.options.size(), [&](Writer& writer, size_t index) {
        write_edns_option(writer, value.options[index]);
    });
}

bool read_opt_builder(Reader& in, OptBuilder& value) {
    const auto udp_size = in.u16();
    const auto ext_rcode = in.u8();
    const auto version = in.u8();
    const auto do_bit = in.boolean();
    const auto z = in.u16();
    if (!udp_size.has_value() || !ext_rcode.has_value() || !version.has_value() ||
        !do_bit.has_value() || !z.has_value()) {
        return false;
    }
    value.udp_size = *udp_size;
    value.ext_rcode = *ext_rcode;
    value.version = *version;
    value.do_bit = *do_bit;
    value.z = *z;
    value.options.clear();
    size_t count = 0;
    if (!in.list(count, 1)) {
        return false;
    }
    value.options.reserve(count);
    for (size_t index = 0; index < count; ++index) {
        EdnsOption option;
        if (!read_edns_option(in, option)) {
            return false;
        }
        value.options.push_back(std::move(option));
    }
    return true;
}

void write_question(Writer& out, const Question& value) {
    out.text(value.name);
    out.u16(value.qtype);
    out.u16(value.qclass);
}

bool read_question(Reader& in, Question& value) {
    const auto name = in.text();
    const auto qtype = in.u16();
    const auto qclass = in.u16();
    if (!name.has_value() || !qtype.has_value() || !qclass.has_value()) {
        return false;
    }
    value.name = std::move(*name);
    value.qtype = *qtype;
    value.qclass = *qclass;
    return true;
}

void write_resource_record(Writer& out, const ResourceRecord& value) {
    out.text(value.name);
    out.u16(value.rtype);
    out.u16(value.class_);
    out.u32(value.ttl);
    write_rdata(out, value.rdata);
}

bool read_resource_record(Reader& in, ResourceRecord& value) {
    const auto name = in.text();
    const auto rtype = in.u16();
    const auto class_value = in.u16();
    const auto ttl = in.u32();
    if (!name.has_value() || !rtype.has_value() || !class_value.has_value() || !ttl.has_value()) {
        return false;
    }
    RData rdata;
    if (!read_rdata(in, rdata)) {
        return false;
    }
    value.name = std::move(*name);
    value.rtype = *rtype;
    value.class_ = *class_value;
    value.ttl = *ttl;
    value.rdata = std::move(rdata);
    return true;
}

void write_parsed_message(Writer& out, const ParsedMessage& value) {
    out.u16(value.id);
    out.u16(value.flags);
    out.list(value.questions.size(), [&](Writer& writer, size_t index) {
        write_question(writer, value.questions[index]);
    });
    out.list(value.answers.size(), [&](Writer& writer, size_t index) {
        write_resource_record(writer, value.answers[index]);
    });
    out.list(value.authorities.size(), [&](Writer& writer, size_t index) {
        write_resource_record(writer, value.authorities[index]);
    });
    out.list(value.additionals.size(), [&](Writer& writer, size_t index) {
        write_resource_record(writer, value.additionals[index]);
    });
    out.opt(value.opt, [](Writer& writer, const OptBuilder& opt) { write_opt_builder(writer, opt); });
}

bool read_parsed_message(Reader& in, ParsedMessage& value) {
    const auto id = in.u16();
    const auto flags = in.u16();
    if (!id.has_value() || !flags.has_value()) {
        return false;
    }
    value.id = *id;
    value.flags = *flags;
    auto read_questions = [&](std::vector<Question>& target) -> bool {
        target.clear();
        size_t count = 0;
        if (!in.list(count, 8)) {
            return false;
        }
        target.reserve(count);
        for (size_t index = 0; index < count; ++index) {
            Question item;
            if (!read_question(in, item)) {
                return false;
            }
            target.push_back(std::move(item));
        }
        return true;
    };
    auto read_records = [&](std::vector<ResourceRecord>& target) -> bool {
        target.clear();
        size_t count = 0;
        if (!in.list(count, 9)) {
            return false;
        }
        target.reserve(count);
        for (size_t index = 0; index < count; ++index) {
            ResourceRecord item;
            if (!read_resource_record(in, item)) {
                return false;
            }
            target.push_back(std::move(item));
        }
        return true;
    };
    if (!read_questions(value.questions) || !read_records(value.answers) ||
        !read_records(value.authorities) || !read_records(value.additionals)) {
        return false;
    }
    value.opt.reset();
    bool present = false;
    if (!in.optional(present, [&](Reader& reader) {
            OptBuilder opt;
            if (!read_opt_builder(reader, opt)) {
                return false;
            }
            value.opt = std::move(opt);
            return true;
        })) {
        return false;
    }
    return true;
}

}  // namespace diting::dns_wire::wrap
