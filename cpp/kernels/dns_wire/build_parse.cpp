#include "kernels/dns_wire/build_internal.hpp"
#include "kernels/dns_wire/dns_wire.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

#include "common/unicode.hpp"

namespace diting::dns_wire {
namespace {

constexpr uint16_t kFlagTc = 0x0200;
constexpr uint16_t kRcodeMask = 0x000f;
constexpr uint32_t kDoBit = 0x8000;
constexpr uint32_t kZMask = 0x7fff;
constexpr uint16_t kDefaultUdpSize = 1232;

std::optional<size_t> checked_add(size_t left, size_t right) noexcept {
    if (left > static_cast<size_t>(-1) - right) {
        return std::nullopt;
    }
    return left + right;
}

bool is_ascii_alnum(uint8_t byte) noexcept {
    return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'z') ||
           (byte >= 'A' && byte <= 'Z');
}

std::optional<std::string> name_only(std::span<const uint8_t> wire, size_t start, size_t end) {
    auto unpacked = unpack_name(wire, start, end);
    if (!unpacked.has_value() || unpacked->second != end) {
        return std::nullopt;
    }
    return std::move(unpacked->first);
}

std::optional<std::vector<std::vector<uint8_t>>> character_strings(
    std::span<const uint8_t> wire, size_t start, size_t end) {
    std::vector<std::vector<uint8_t>> strings;
    size_t offset = start;
    while (offset < end) {
        const size_t length = wire[offset];
        const size_t data_start = offset + 1;
        const size_t data_end = data_start + length;
        if (data_end > end) {
            return std::nullopt;
        }
        const auto chunk = wire.subspan(data_start, length);
        strings.emplace_back(chunk.begin(), chunk.end());
        offset = data_end;
    }
    return strings;
}

std::optional<std::pair<std::string, size_t>> read_character_string(
    std::span<const uint8_t> wire, size_t start, size_t end) {
    if (start >= end) {
        return std::nullopt;
    }
    const size_t length = wire[start];
    const size_t data_start = start + 1;
    const size_t data_end = data_start + length;
    if (data_end > end) {
        return std::nullopt;
    }
    const auto chunk = wire.subspan(data_start, length);
    const std::string_view text(reinterpret_cast<const char*>(chunk.data()), chunk.size());
    if (!unicode::is_valid_utf8(text)) {
        return std::nullopt;
    }
    return std::make_pair(std::string(text), data_end);
}

std::optional<size_t> parse_section(std::span<const uint8_t> wire, size_t offset, uint16_t count,
                                    bool recognize_opt, std::vector<ResourceRecord>& records,
                                    std::optional<OptBuilder>& opt) {
    for (size_t index = 0; index < count; ++index) {
        auto unpacked = unpack_name(wire, offset, wire.size());
        if (!unpacked.has_value()) {
            return std::nullopt;
        }
        const auto header = read_record_header(wire, unpacked->second);
        if (!header.has_value()) {
            return std::nullopt;
        }
        const size_t rdata_start = unpacked->second + kRecordHeaderLen;
        const auto rdata_end = checked_add(rdata_start, header->rd_length);
        if (!rdata_end.has_value() || *rdata_end > wire.size()) {
            return std::nullopt;
        }
        if (recognize_opt && header->rrtype == kTypeOpt && !opt.has_value() &&
            unpacked->first == ".") {
            auto options = detail::decode_options(
                wire.subspan(rdata_start, *rdata_end - rdata_start));
            if (!options.has_value()) {
                return std::nullopt;
            }
            OptBuilder builder;
            builder.udp_size = header->class_;
            builder.do_bit = (header->ttl & kDoBit) != 0;
            builder.ext_rcode = static_cast<uint8_t>(header->ttl >> 24);
            builder.version = static_cast<uint8_t>(header->ttl >> 16);
            builder.z = static_cast<uint16_t>(header->ttl & kZMask);
            builder.options = std::move(*options);
            opt = std::move(builder);
        } else {
            auto rdata = parse_rdata(wire, rdata_start, header->rd_length, header->rrtype);
            if (!rdata.has_value()) {
                return std::nullopt;
            }
            records.push_back(ResourceRecord{std::move(unpacked->first), header->rrtype,
                                             header->class_, header->ttl, std::move(*rdata)});
        }
        offset = *rdata_end;
    }
    return offset;
}

}  // namespace

std::optional<std::vector<SvcParam>> decode_svc_params(std::span<const uint8_t> bytes) {
    std::vector<SvcParam> params;
    size_t offset = 0;
    std::optional<uint16_t> previous_key;
    while (offset < bytes.size()) {
        const auto header_end = checked_add(offset, 4);
        if (!header_end.has_value() || *header_end > bytes.size()) {
            return std::nullopt;
        }
        const uint16_t key =
            static_cast<uint16_t>((static_cast<uint16_t>(bytes[offset]) << 8) | bytes[offset + 1]);
        if (previous_key.has_value() && key <= *previous_key) {
            return std::nullopt;
        }
        previous_key = key;
        const size_t length = static_cast<size_t>(
            (static_cast<uint16_t>(bytes[offset + 2]) << 8) | bytes[offset + 3]);
        const size_t start = offset + 4;
        const auto end = checked_add(start, length);
        if (!end.has_value() || *end > bytes.size()) {
            return std::nullopt;
        }
        const auto value = bytes.subspan(start, length);
        params.emplace_back(key, std::vector<uint8_t>(value.begin(), value.end()));
        offset = *end;
    }
    return params;
}

std::optional<RData> parse_rdata(std::span<const uint8_t> wire, size_t start, size_t rdlength,
                                 uint16_t rtype) {
    const auto end_value = checked_add(start, rdlength);
    if (!end_value.has_value() || *end_value > wire.size()) {
        return std::nullopt;
    }
    const size_t end = *end_value;
    const auto bytes = wire.subspan(start, rdlength);
    if (rdlength == 0) {
        if (rtype == kTypeTxt) {
            return RData(TxtData{});
        }
        return RData(RawData{});
    }
    switch (rtype) {
        case kTypeA: {
            if (bytes.size() != 4) {
                return std::nullopt;
            }
            ip::V4 address;
            std::copy_n(bytes.begin(), 4, address.octets.begin());
            return RData::a(address);
        }
        case kTypeAaaa: {
            if (bytes.size() != 16) {
                return std::nullopt;
            }
            ip::V6 address;
            std::copy_n(bytes.begin(), 16, address.octets.begin());
            return RData::aaaa(address);
        }
        case kTypeCname: {
            auto target = name_only(wire, start, end);
            if (!target.has_value()) {
                return std::nullopt;
            }
            return RData::cname(std::move(*target));
        }
        case kTypePtr: {
            auto target = name_only(wire, start, end);
            if (!target.has_value()) {
                return std::nullopt;
            }
            return RData::ptr(std::move(*target));
        }
        case kTypeNs: {
            auto target = name_only(wire, start, end);
            if (!target.has_value()) {
                return std::nullopt;
            }
            return RData::ns(std::move(*target));
        }
        case kTypeSoa: {
            auto mname = unpack_name(wire, start, end);
            if (!mname.has_value()) {
                return std::nullopt;
            }
            auto rname = unpack_name(wire, mname->second, end);
            if (!rname.has_value()) {
                return std::nullopt;
            }
            const auto fields_end = checked_add(rname->second, 20);
            if (!fields_end.has_value() || *fields_end != end) {
                return std::nullopt;
            }
            const size_t offset = rname->second;
            const auto serial = read_u32(wire, offset);
            const auto refresh = read_u32(wire, offset + 4);
            const auto retry = read_u32(wire, offset + 8);
            const auto expire = read_u32(wire, offset + 12);
            const auto minimum = read_u32(wire, offset + 16);
            if (!serial || !refresh || !retry || !expire || !minimum) {
                return std::nullopt;
            }
            return RData(SoaData{mname->first, rname->first, *serial, *refresh, *retry, *expire,
                                 *minimum});
        }
        case kTypeMx: {
            const auto preference_end = checked_add(start, 2);
            if (!preference_end.has_value() || *preference_end > end) {
                return std::nullopt;
            }
            const auto preference = read_u16(wire, start);
            if (!preference.has_value()) {
                return std::nullopt;
            }
            auto exchange = unpack_name(wire, start + 2, end);
            if (!exchange.has_value() || exchange->second != end) {
                return std::nullopt;
            }
            return RData(MxData{*preference, exchange->first});
        }
        case kTypeTxt: {
            auto strings = character_strings(wire, start, end);
            if (!strings.has_value()) {
                return std::nullopt;
            }
            return RData::txt(std::move(*strings));
        }
        case kTypeSrv: {
            const auto header_end = checked_add(start, 6);
            if (!header_end.has_value() || *header_end > end) {
                return std::nullopt;
            }
            auto target = unpack_name(wire, start + 6, end);
            if (!target.has_value() || target->second != end) {
                return std::nullopt;
            }
            const auto priority = read_u16(wire, start);
            const auto weight = read_u16(wire, start + 2);
            const auto port = read_u16(wire, start + 4);
            if (!priority || !weight || !port) {
                return std::nullopt;
            }
            return RData(SrvData{*priority, *weight, *port, target->first});
        }
        case kTypeHinfo: {
            auto cpu = read_character_string(wire, start, end);
            if (!cpu.has_value()) {
                return std::nullopt;
            }
            auto os = read_character_string(wire, cpu->second, end);
            if (!os.has_value() || os->second != end) {
                return std::nullopt;
            }
            return RData(HinfoData{cpu->first, os->first});
        }
        case kTypeCaa: {
            if (bytes.size() < 2) {
                return std::nullopt;
            }
            const size_t tag_length = bytes[1];
            const auto tag_end = checked_add(2, tag_length);
            if (!tag_end.has_value() || tag_length == 0 || *tag_end > bytes.size()) {
                return std::nullopt;
            }
            for (size_t index = 2; index < *tag_end; ++index) {
                if (!is_ascii_alnum(bytes[index])) {
                    return std::nullopt;
                }
            }
            const auto tag_bytes = bytes.subspan(2, tag_length);
            const std::string tag(tag_bytes.begin(), tag_bytes.end());
            const auto value = bytes.subspan(*tag_end);
            return RData(CaaData{bytes[0], tag, std::vector<uint8_t>(value.begin(), value.end())});
        }
        case kTypeNaptr: {
            const auto header_end = checked_add(start, 4);
            if (!header_end.has_value() || *header_end > end) {
                return std::nullopt;
            }
            const auto order = read_u16(wire, start);
            const auto preference = read_u16(wire, start + 2);
            if (!order || !preference) {
                return std::nullopt;
            }
            auto flags = read_character_string(wire, start + 4, end);
            if (!flags.has_value()) {
                return std::nullopt;
            }
            auto services = read_character_string(wire, flags->second, end);
            if (!services.has_value()) {
                return std::nullopt;
            }
            auto regexp = read_character_string(wire, services->second, end);
            if (!regexp.has_value()) {
                return std::nullopt;
            }
            auto replacement = unpack_name(wire, regexp->second, end);
            if (!replacement.has_value() || replacement->second != end) {
                return std::nullopt;
            }
            return RData(NaptrData{*order, *preference, flags->first, services->first,
                                   regexp->first, replacement->first});
        }
        case kTypeSvcb:
        case kTypeHttps: {
            if (bytes.size() < 3) {
                return std::nullopt;
            }
            const auto priority = read_u16(wire, start);
            if (!priority.has_value()) {
                return std::nullopt;
            }
            auto target = unpack_name_uncompressed(wire, start + 2, end);
            if (!target.has_value()) {
                return std::nullopt;
            }
            auto params = decode_svc_params(
                wire.subspan(target->second, end - target->second));
            if (!params.has_value()) {
                return std::nullopt;
            }
            SvcbRData data{*priority, target->first};
            data.params = std::move(*params);
            if (rtype == kTypeSvcb) {
                return RData(SvcbData{std::move(data)});
            }
            return RData(HttpsData{std::move(data)});
        }
        default:
            return RData(RawData{std::vector<uint8_t>(bytes.begin(), bytes.end())});
    }
}

std::optional<ParsedMessage> ParsedMessage::parse(std::span<const uint8_t> wire) {
    const auto header = parse_header(wire);
    if (!header.has_value()) {
        return std::nullopt;
    }
    size_t offset = 12;
    std::vector<Question> questions;
    questions.reserve(section_capacity(header->question_count, wire.size() - offset,
                                       kMinQuestionWireLen));
    for (size_t index = 0; index < header->question_count; ++index) {
        auto parsed = parse_question(wire, offset, true);
        if (!parsed.has_value() || parsed->second <= offset) {
            return std::nullopt;
        }
        questions.push_back(std::move(parsed->first));
        offset = parsed->second;
    }
    if (questions.size() != header->question_count) {
        return std::nullopt;
    }
    std::optional<OptBuilder> opt;
    std::vector<ResourceRecord> answers;
    answers.reserve(section_capacity(header->answer_count, wire.size() - offset,
                                     kMinRecordWireLen));
    auto next = parse_section(wire, offset, header->answer_count, false, answers, opt);
    if (!next.has_value()) {
        return std::nullopt;
    }
    offset = *next;
    std::vector<ResourceRecord> authorities;
    authorities.reserve(section_capacity(header->authority_count, wire.size() - offset,
                                         kMinRecordWireLen));
    next = parse_section(wire, offset, header->authority_count, false, authorities, opt);
    if (!next.has_value()) {
        return std::nullopt;
    }
    offset = *next;
    std::vector<ResourceRecord> additionals;
    additionals.reserve(section_capacity(header->additional_count, wire.size() - offset,
                                         kMinRecordWireLen));
    next = parse_section(wire, offset, header->additional_count, true, additionals, opt);
    if (!next.has_value()) {
        return std::nullopt;
    }
    ParsedMessage message;
    message.id = header->id;
    message.flags = header->flags;
    message.questions = std::move(questions);
    message.answers = std::move(answers);
    message.authorities = std::move(authorities);
    message.additionals = std::move(additionals);
    message.opt = std::move(opt);
    return message;
}

std::optional<std::vector<uint8_t>> ParsedMessage::to_wire() const {
    detail::MessageSections sections;
    sections.id = id;
    sections.flags = flags;
    sections.questions = questions;
    sections.answers = answers;
    sections.authorities = authorities;
    sections.additionals = additionals;
    sections.opt = opt.has_value() ? &*opt : nullptr;
    return detail::encode_message(sections);
}

uint8_t ParsedMessage::rcode() const noexcept {
    const uint8_t low = static_cast<uint8_t>(flags & kRcodeMask);
    if (opt.has_value()) {
        return static_cast<uint8_t>((opt->ext_rcode << 4) | low);
    }
    return low;
}

void ParsedMessage::set_rcode(uint8_t rcode_value) {
    if (rcode_value <= 0x0f) {
        flags = static_cast<uint16_t>((flags & ~kRcodeMask) | rcode_value);
        if (opt.has_value()) {
            opt->ext_rcode = 0;
        }
        return;
    }
    flags = static_cast<uint16_t>(flags & ~kRcodeMask);
    if (!opt.has_value()) {
        opt.emplace(kDefaultUdpSize);
    }
    opt->ext_rcode = static_cast<uint8_t>(rcode_value >> 4);
}

const Question* ParsedMessage::question() const noexcept {
    if (questions.empty()) {
        return nullptr;
    }
    return &questions.front();
}

std::vector<ip::Address> ParsedMessage::answer_addrs() const {
    std::vector<ip::Address> result;
    for (const auto& record : answers) {
        if (const auto* a = std::get_if<AData>(&record.rdata.value()); a != nullptr) {
            result.emplace_back(a->address);
        } else if (const auto* aaaa = std::get_if<AaaaData>(&record.rdata.value());
                   aaaa != nullptr) {
            result.emplace_back(aaaa->address);
        }
    }
    return result;
}

std::vector<std::string> ParsedMessage::answer_cnames() const {
    std::vector<std::string> result;
    for (const auto& record : answers) {
        if (const auto* cname = std::get_if<CnameData>(&record.rdata.value()); cname != nullptr) {
            result.push_back(cname->target);
        }
    }
    return result;
}

bool ParsedMessage::strip_ipv6_hints() {
    bool changed = false;
    auto strip = [&changed](std::vector<ResourceRecord>& records) {
        for (auto& record : records) {
            SvcbRData* svcb = nullptr;
            if (auto* https = std::get_if<HttpsData>(&record.rdata.value()); https != nullptr) {
                svcb = &https->data;
            } else if (auto* data = std::get_if<SvcbData>(&record.rdata.value());
                       data != nullptr) {
                svcb = &data->data;
            }
            if (svcb == nullptr) {
                continue;
            }
            const size_t before = svcb->params.size();
            svcb->params.erase(
                std::remove_if(svcb->params.begin(), svcb->params.end(),
                               [](const SvcParam& param) {
                                   return param.key == kSvcbKeyIpv6Hint;
                               }),
                svcb->params.end());
            changed = changed || svcb->params.size() != before;
        }
    };
    strip(answers);
    strip(authorities);
    strip(additionals);
    return changed;
}

std::optional<OptBuilder> ParsedMessage::take_opt() {
    auto result = std::move(opt);
    opt.reset();
    return result;
}

std::span<const EdnsOption> ParsedMessage::opt_options() const noexcept {
    if (!opt.has_value()) {
        return {};
    }
    return opt->options;
}

void ParsedMessage::push_opt_option(EdnsOption option) {
    if (!opt.has_value()) {
        opt.emplace(kDefaultUdpSize);
    }
    opt->options.push_back(std::move(option));
}

bool ParsedMessage::remove_opt_option(uint16_t code) {
    if (!opt.has_value()) {
        return false;
    }
    const size_t before = opt->options.size();
    opt->options.erase(std::remove_if(opt->options.begin(), opt->options.end(),
                                      [code](const EdnsOption& option) {
                                          return option.code() == code;
                                      }),
                       opt->options.end());
    return opt->options.size() != before;
}

bool ParsedMessage::truncate_to(size_t max) {
    const auto wire = to_wire();
    if (!wire.has_value() || wire->size() <= max) {
        return false;
    }
    flags = static_cast<uint16_t>(flags | kFlagTc);
    while (!additionals.empty() && !fits(max)) {
        additionals.pop_back();
    }
    while (!authorities.empty() && !fits(max)) {
        authorities.pop_back();
    }
    while (!answers.empty() && !fits(max)) {
        answers.pop_back();
    }
    return fits(max);
}

bool ParsedMessage::fits(size_t max) const {
    const auto wire = to_wire();
    return wire.has_value() && wire->size() <= max;
}

}  // namespace diting::dns_wire
