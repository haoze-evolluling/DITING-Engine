#include "kernels/dns_wire/dns_wire.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace diting::dns_wire {

size_t section_capacity(uint16_t count, size_t remaining, size_t min_element_len) {
    const size_t minimum = min_element_len == 0 ? 1 : min_element_len;
    return std::min<size_t>(count, remaining / minimum);
}

std::optional<MessageHeader> parse_header(std::span<const uint8_t> wire) {
    if (wire.size() < 12) {
        return std::nullopt;
    }
    const auto id = read_u16(wire, 0);
    const auto flags = read_u16(wire, 2);
    const auto question_count = read_u16(wire, 4);
    const auto answer_count = read_u16(wire, 6);
    const auto authority_count = read_u16(wire, 8);
    const auto additional_count = read_u16(wire, 10);
    if (!id || !flags || !question_count || !answer_count || !authority_count ||
        !additional_count) {
        return std::nullopt;
    }
    return MessageHeader{*id, *flags, *question_count, *answer_count, *authority_count,
                         *additional_count};
}

std::optional<std::pair<Question, size_t>> parse_question(std::span<const uint8_t> wire,
                                                          size_t offset, bool strict) {
    auto unpacked = unpack_name(wire, offset, wire.size());
    if (!unpacked.has_value()) {
        return std::nullopt;
    }
    std::string name = std::move(unpacked->first);
    size_t next = unpacked->second;
    if (strict && (next > wire.size() || wire.size() - next < 4)) {
        return std::nullopt;
    }
    const auto qtype_value = read_u16(wire, next);
    if (!qtype_value.has_value()) {
        return std::make_pair(Question{std::move(name), 0, 0}, wire.size());
    }
    const uint16_t qtype = *qtype_value;
    next += 2;
    if (next == wire.size()) {
        return std::make_pair(Question{std::move(name), qtype, 0}, next);
    }
    const auto qclass_value = read_u16(wire, next);
    if (!qclass_value.has_value()) {
        return std::make_pair(Question{std::move(name), qtype, 0}, wire.size());
    }
    const uint16_t qclass = *qclass_value;
    next += 2;
    return std::make_pair(Question{std::move(name), qtype, qclass}, next);
}

std::optional<std::vector<Record>> parse_answer_records(std::span<const uint8_t> wire) {
    if (wire.size() < 12) {
        return std::nullopt;
    }
    const auto question_count_value = read_u16(wire, 4);
    const auto answer_count_value = read_u16(wire, 6);
    if (!question_count_value || !answer_count_value) {
        return std::nullopt;
    }
    const size_t question_count = *question_count_value;
    const size_t answer_count = *answer_count_value;
    size_t offset = 12;
    for (size_t index = 0; index < question_count; ++index) {
        const auto next = skip_name(wire, offset, wire.size());
        if (!next.has_value()) {
            return std::nullopt;
        }
        if (*next > wire.size() || wire.size() - *next < 4) {
            return std::nullopt;
        }
        offset = *next + 4;
    }
    std::vector<Record> records;
    for (size_t index = 0; index < answer_count; ++index) {
        if (offset == wire.size()) {
            break;
        }
        auto unpacked = unpack_name(wire, offset, wire.size());
        if (!unpacked.has_value()) {
            return std::nullopt;
        }
        const auto header = read_record_header(wire, unpacked->second);
        if (!header.has_value()) {
            return std::nullopt;
        }
        const size_t rdata = unpacked->second + kRecordHeaderLen;
        if (rdata > wire.size() || wire.size() - rdata < header->rd_length) {
            return std::nullopt;
        }
        const size_t end = rdata + header->rd_length;
        const auto data = wire.subspan(rdata, end - rdata);
        records.push_back(Record{std::move(unpacked->first), header->rrtype, header->class_,
                                 header->ttl, std::vector<uint8_t>(data.begin(), data.end())});
        offset = end;
    }
    return records;
}

}  // namespace diting::dns_wire
