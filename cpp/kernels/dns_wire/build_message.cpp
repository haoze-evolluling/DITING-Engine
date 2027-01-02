#include "kernels/dns_wire/build_internal.hpp"
#include "kernels/dns_wire/dns_wire.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace diting::dns_wire {
namespace {

constexpr uint16_t kFlagQr = 0x8000;
constexpr uint16_t kFlagAa = 0x0400;
constexpr uint16_t kFlagTc = 0x0200;
constexpr uint16_t kFlagRd = 0x0100;
constexpr uint16_t kFlagRa = 0x0080;
constexpr uint16_t kFlagAd = 0x0020;
constexpr uint16_t kFlagCd = 0x0010;
constexpr uint16_t kRcodeMask = 0x000f;

void push_u16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value & 0xff));
}

void push_u32(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>((value >> 16) & 0xff));
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>(value & 0xff));
}

}  // namespace

namespace detail {

bool encode_record(const ResourceRecord& record, NameWriter& names, std::vector<uint8_t>& out) {
    if (!names.write_name(out, record.name)) {
        return false;
    }
    push_u16(out, record.rtype);
    push_u16(out, record.class_);
    push_u32(out, record.ttl);
    const size_t length_at = out.size();
    out.push_back(0);
    out.push_back(0);
    const size_t rdata_start = out.size();
    if (!record.rdata.encode(names, out)) {
        return false;
    }
    const size_t length = out.size() - rdata_start;
    if (length > 0xffff) {
        return false;
    }
    out[length_at] = static_cast<uint8_t>(length >> 8);
    out[length_at + 1] = static_cast<uint8_t>(length & 0xff);
    return true;
}

std::optional<std::vector<uint8_t>> encode_message(const MessageSections& sections) {
    if (sections.questions.size() > 0xffff || sections.answers.size() > 0xffff ||
        sections.authorities.size() > 0xffff) {
        return std::nullopt;
    }
    const size_t additional_count =
        sections.additionals.size() + (sections.opt != nullptr ? 1 : 0);
    if (additional_count > 0xffff) {
        return std::nullopt;
    }
    std::vector<uint8_t> out;
    out.reserve(512);
    push_u16(out, sections.id);
    push_u16(out, sections.flags);
    push_u16(out, static_cast<uint16_t>(sections.questions.size()));
    push_u16(out, static_cast<uint16_t>(sections.answers.size()));
    push_u16(out, static_cast<uint16_t>(sections.authorities.size()));
    push_u16(out, static_cast<uint16_t>(additional_count));
    NameWriter names;
    for (const auto& question : sections.questions) {
        if (!names.write_name(out, question.name)) {
            return std::nullopt;
        }
        push_u16(out, question.qtype);
        push_u16(out, question.qclass);
    }
    for (const auto& record : sections.answers) {
        if (!encode_record(record, names, out)) {
            return std::nullopt;
        }
    }
    for (const auto& record : sections.authorities) {
        if (!encode_record(record, names, out)) {
            return std::nullopt;
        }
    }
    for (const auto& record : sections.additionals) {
        if (!encode_record(record, names, out)) {
            return std::nullopt;
        }
    }
    if (sections.opt != nullptr && !sections.opt->encode(out)) {
        return std::nullopt;
    }
    return out;
}

}  // namespace detail

std::optional<MessageBuilder> MessageBuilder::reply_to(std::span<const uint8_t> query) {
    const auto header = parse_header(query);
    if (!header.has_value() || header->is_response() || header->question_count != 1) {
        return std::nullopt;
    }
    const auto parsed = parse_question(query, 12, true);
    if (!parsed.has_value()) {
        return std::nullopt;
    }
    MessageBuilder builder;
    builder.id_ = header->id;
    builder.flags_ = static_cast<uint16_t>(kFlagQr | (header->flags & (kFlagRd | kFlagCd)));
    builder.questions_.push_back(parsed->first);
    return builder;
}

MessageBuilder MessageBuilder::query(std::string_view name, uint16_t qtype, uint16_t qclass) {
    MessageBuilder builder;
    builder.id_ = 0;
    builder.flags_ = kFlagRd;
    builder.questions_.push_back(Question{std::string(name), qtype, qclass});
    return builder;
}

MessageBuilder& MessageBuilder::set_id(uint16_t value) noexcept {
    id_ = value;
    return *this;
}

MessageBuilder& MessageBuilder::set_rcode(uint8_t rcode) noexcept {
    flags_ = static_cast<uint16_t>((flags_ & ~kRcodeMask) | (static_cast<uint16_t>(rcode) & kRcodeMask));
    return *this;
}

namespace {

void set_flag(uint16_t& flags, uint16_t mask, bool enabled) noexcept {
    if (enabled) {
        flags = static_cast<uint16_t>(flags | mask);
    } else {
        flags = static_cast<uint16_t>(flags & ~mask);
    }
}

}  // namespace

MessageBuilder& MessageBuilder::set_authoritative(bool value) noexcept {
    set_flag(flags_, kFlagAa, value);
    return *this;
}

MessageBuilder& MessageBuilder::set_recursion_available(bool value) noexcept {
    set_flag(flags_, kFlagRa, value);
    return *this;
}

MessageBuilder& MessageBuilder::set_truncated(bool value) noexcept {
    set_flag(flags_, kFlagTc, value);
    return *this;
}

MessageBuilder& MessageBuilder::set_recursion_desired(bool value) noexcept {
    set_flag(flags_, kFlagRd, value);
    return *this;
}

MessageBuilder& MessageBuilder::set_authentic_data(bool value) noexcept {
    set_flag(flags_, kFlagAd, value);
    return *this;
}

MessageBuilder& MessageBuilder::set_checking_disabled(bool value) noexcept {
    set_flag(flags_, kFlagCd, value);
    return *this;
}

MessageBuilder& MessageBuilder::push_answer(ResourceRecord record) {
    answers_.push_back(std::move(record));
    return *this;
}

MessageBuilder& MessageBuilder::push_authority(ResourceRecord record) {
    authorities_.push_back(std::move(record));
    return *this;
}

MessageBuilder& MessageBuilder::push_additional(ResourceRecord record) {
    additionals_.push_back(std::move(record));
    return *this;
}

MessageBuilder& MessageBuilder::with_opt(OptBuilder opt) {
    opt_ = std::move(opt);
    return *this;
}

MessageBuilder& MessageBuilder::clear_opt() noexcept {
    opt_.reset();
    return *this;
}

std::optional<std::vector<uint8_t>> MessageBuilder::finish() const {
    detail::MessageSections sections;
    sections.id = id_;
    sections.flags = flags_;
    sections.questions = questions_;
    sections.answers = answers_;
    sections.authorities = authorities_;
    sections.additionals = additionals_;
    sections.opt = opt_.has_value() ? &*opt_ : nullptr;
    return detail::encode_message(sections);
}

}  // namespace diting::dns_wire
