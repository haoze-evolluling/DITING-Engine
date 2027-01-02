#include "kernels/dns_wire/dns_wire.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/ip_address.hpp"
#include "kernels/name/name.hpp"

namespace diting::dns_wire {
namespace {

constexpr uint16_t kTypeDname = 39;
constexpr uint16_t kRcodeNameError = 3;

std::optional<uint16_t> to_offset(size_t offset) noexcept {
    if (offset > 0xffff) {
        return std::nullopt;
    }
    return static_cast<uint16_t>(offset);
}

bool svcb_has_ipv6_hint(std::span<const uint8_t> wire, size_t rdata, size_t rdata_end) {
    if (rdata_end < rdata + 3) {
        return true;
    }
    const auto unpacked = read_name(wire, rdata + 2, rdata_end);
    if (!unpacked.has_value()) {
        return true;
    }
    size_t params_at = unpacked->second;
    while (params_at < rdata_end) {
        if (params_at + 4 > rdata_end) {
            return true;
        }
        const auto key = read_u16(wire, params_at);
        const auto length = read_u16(wire, params_at + 2);
        if (!key || !length) {
            return true;
        }
        params_at += 4;
        const size_t len = *length;
        if (params_at + len > rdata_end) {
            return true;
        }
        if (*key == kSvcbKeyIpv6Hint) {
            return true;
        }
        params_at += len;
    }
    return false;
}

void push_ip(ResponseMeta& meta, std::string address) {
    for (const auto& seen : meta.ips) {
        if (seen == address) {
            return;
        }
    }
    meta.ips.push_back(std::move(address));
}

bool parse_answer(std::span<const uint8_t> wire, uint16_t rrtype, uint32_t ttl, size_t rd_length,
                  size_t header, size_t rdata_end, ResponseMeta& meta) {
    const size_t rdata = header + kRecordHeaderLen;
    if (rrtype != kTypeOpt) {
        if (!meta.min_ttl.has_value() || *meta.min_ttl > ttl) {
            meta.min_ttl = ttl;
        }
        const auto offset = to_offset(header + 4);
        if (!offset.has_value()) {
            return false;
        }
        meta.answer_ttl_offsets.push_back(*offset);
    }
    if (rd_length == 0) {
        return true;
    }
    switch (rrtype) {
        case kTypeA:
            if (rd_length != 4) {
                return false;
            }
            push_ip(meta, format_ipv4(wire.subspan(rdata, 4)));
            break;
        case kTypeAaaa:
            if (rd_length != 16) {
                return false;
            }
            push_ip(meta, format_ipv6(wire.subspan(rdata, 16)));
            break;
        case kTypeCname:
        case kTypeDname: {
            const auto unpacked = read_name(wire, rdata, rdata_end);
            if (!unpacked.has_value() || unpacked->second != rdata_end) {
                return false;
            }
            break;
        }
        case kTypeSvcb:
        case kTypeHttps: {
            if (rd_length < 3) {
                return false;
            }
            const auto unpacked = read_name(wire, rdata + 2, rdata_end);
            if (!unpacked.has_value() || unpacked->second > rdata_end) {
                return false;
            }
            break;
        }
        default:
            break;
    }
    return true;
}

void extract_ech_targets(std::span<const uint8_t> wire, std::string_view owner, size_t params_at,
                         size_t rdata_end, std::vector<AliasTarget>& aliases) {
    while (params_at + 4 <= rdata_end) {
        const auto key = read_u16(wire, params_at);
        const auto length = read_u16(wire, params_at + 2);
        if (!key || !length) {
            return;
        }
        params_at += 4;
        const size_t len = *length;
        if (params_at + len > rdata_end) {
            return;
        }
        if (*key == kSvcbKeyEch) {
            for (const auto& target : ech_public_names(wire.subspan(params_at, len))) {
                if (name::is_ech_public_name(target)) {
                    continue;
                }
                aliases.push_back(AliasTarget{std::string(owner), target, ChainKind::Svcb, false});
            }
        }
        params_at += len;
    }
}

void collect_alias_target(std::span<const uint8_t> wire, const std::string& owner, uint16_t rrtype,
                          size_t rdata, size_t rdata_end, std::vector<AliasTarget>& aliases) {
    if (rrtype == kTypeCname || rrtype == kTypeDname) {
        const auto unpacked = read_name(wire, rdata, rdata_end);
        if (unpacked.has_value() && !unpacked->first.empty()) {
            aliases.push_back(AliasTarget{owner, unpacked->first, ChainKind::Cname,
                                          rrtype == kTypeDname});
        }
        return;
    }
    if (rrtype != kTypeSvcb && rrtype != kTypeHttps) {
        return;
    }
    if (rdata_end < rdata + 3) {
        return;
    }
    const size_t target_at = rdata + 2;
    std::optional<std::string> target;
    size_t params_at = rdata_end;
    const auto unpacked = read_name(wire, target_at, rdata_end);
    if (unpacked.has_value()) {
        if (!unpacked->first.empty()) {
            target = unpacked->first;
        } else {
            target = owner;
        }
        params_at = unpacked->second;
    } else {
        params_at = scan_name_wire(wire, target_at).value_or(rdata_end);
    }
    if (target.has_value()) {
        aliases.push_back(AliasTarget{owner, *target, ChainKind::Svcb, false});
    }
    extract_ech_targets(wire, owner, std::min(params_at, rdata_end), rdata_end, aliases);
}

std::optional<std::pair<uint32_t, uint32_t>> parse_soa(std::span<const uint8_t> wire, uint32_t ttl,
                                                       size_t rd_length, size_t rdata,
                                                       size_t rdata_end) {
    if (rd_length == 0) {
        return std::make_pair(ttl, uint32_t{0});
    }
    auto offset = skip_name(wire, rdata, rdata_end);
    if (!offset.has_value()) {
        return std::nullopt;
    }
    if (*offset == rdata_end) {
        return std::make_pair(ttl, uint32_t{0});
    }
    offset = skip_name(wire, *offset, rdata_end);
    if (!offset.has_value()) {
        return std::nullopt;
    }
    const size_t remaining = rdata_end - *offset;
    switch (remaining) {
        case 0:
        case 4:
        case 8:
        case 12:
        case 16:
            return std::make_pair(ttl, uint32_t{0});
        case 20: {
            const auto minimum = read_u32(wire, *offset + 16);
            if (!minimum.has_value()) {
                return std::nullopt;
            }
            return std::make_pair(ttl, *minimum);
        }
        default:
            return std::nullopt;
    }
}

bool is_unspecified_or_loopback(const std::string& text) {
    const auto parsed = ip::parse(text);
    if (!parsed.has_value()) {
        return false;
    }
    if (const auto* v4 = std::get_if<ip::V4>(&*parsed); v4 != nullptr) {
        const auto& o = v4->octets;
        const bool unspecified = o[0] == 0 && o[1] == 0 && o[2] == 0 && o[3] == 0;
        const bool loopback = o[0] == 127;
        return unspecified || loopback;
    }
    const auto& o = std::get<ip::V6>(*parsed).octets;
    bool all_zero = true;
    for (uint8_t byte : o) {
        if (byte != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) {
        return true;
    }
    bool loopback = true;
    for (size_t index = 0; index < 15; ++index) {
        if (o[index] != 0) {
            loopback = false;
            break;
        }
    }
    return loopback && o[15] == 1;
}

}  // namespace

std::string_view chain_kind_as_str(ChainKind kind) noexcept {
    return kind == ChainKind::Cname ? "cname" : "svcb";
}

uint8_t chain_kind_code(ChainKind kind) noexcept {
    return kind == ChainKind::Cname ? 0 : 1;
}

std::optional<ChainKind> chain_kind_from_code(uint8_t code) noexcept {
    if (code == 0) {
        return ChainKind::Cname;
    }
    if (code == 1) {
        return ChainKind::Svcb;
    }
    return std::nullopt;
}

std::string format_ipv4(std::span<const uint8_t> bytes) {
    return std::to_string(bytes[0]) + "." + std::to_string(bytes[1]) + "." +
           std::to_string(bytes[2]) + "." + std::to_string(bytes[3]);
}

std::string format_ipv6(std::span<const uint8_t> bytes) {
    ip::V6 raw;
    std::copy_n(bytes.begin(), 16, raw.octets.begin());
    bool mapped = true;
    for (size_t index = 0; index < 10; ++index) {
        if (raw.octets[index] != 0) {
            mapped = false;
            break;
        }
    }
    if (mapped && raw.octets[10] == 0xff && raw.octets[11] == 0xff) {
        return format_ipv4(std::span<const uint8_t>(raw.octets).subspan(12, 4));
    }
    return ip::format_v6(raw);
}

std::optional<ResponseMeta> parse_response(std::span<const uint8_t> wire) {
    if (wire.size() < 12) {
        return std::nullopt;
    }
    const auto flags = read_u16(wire, 2);
    const auto question_count_value = read_u16(wire, 4);
    const auto answer_count_value = read_u16(wire, 6);
    const auto authority_count_value = read_u16(wire, 8);
    const auto additional_count_value = read_u16(wire, 10);
    if (!flags || !question_count_value || !answer_count_value || !authority_count_value ||
        !additional_count_value) {
        return std::nullopt;
    }
    const size_t question_count = *question_count_value;
    const size_t answer_count = *answer_count_value;
    const size_t authority_count = *authority_count_value;
    const size_t additional_count = *additional_count_value;

    size_t offset = 12;
    std::vector<std::string> qnames;
    for (size_t index = 0; index < question_count; ++index) {
        auto unpacked = read_name(wire, offset, wire.size());
        if (!unpacked.has_value()) {
            return std::nullopt;
        }
        if (!unpacked->first.empty()) {
            qnames.push_back(std::move(unpacked->first));
        }
        if (unpacked->second > wire.size() || wire.size() - unpacked->second < 4) {
            return std::nullopt;
        }
        offset = unpacked->second + 4;
    }

    ResponseMeta meta;
    meta.truncated = (*flags & 0x0200) != 0;
    meta.rcode = static_cast<uint8_t>(*flags & 0x000f);
    std::optional<std::pair<uint32_t, uint32_t>> first_soa;
    size_t parsed_answers = 0;
    std::vector<AliasTarget> aliases;

    const size_t total_records = answer_count + authority_count + additional_count;
    for (size_t index = 0; index < total_records; ++index) {
        auto unpacked = read_name(wire, offset, wire.size());
        if (!unpacked.has_value()) {
            return std::nullopt;
        }
        const size_t header_at = unpacked->second;
        if (header_at > wire.size() || wire.size() - header_at < kRecordHeaderLen) {
            return std::nullopt;
        }
        const auto record = read_record_header(wire, header_at);
        if (!record.has_value()) {
            return std::nullopt;
        }
        const size_t rdata = header_at + kRecordHeaderLen;
        if (rdata > wire.size() || wire.size() - rdata < record->rd_length) {
            return std::nullopt;
        }
        const size_t rdata_end = rdata + record->rd_length;
        if ((record->rrtype == kTypeSvcb || record->rrtype == kTypeHttps) &&
            !meta.has_ipv6_hints && svcb_has_ipv6_hint(wire, rdata, rdata_end)) {
            meta.has_ipv6_hints = true;
        }
        if (index < answer_count) {
            if (!parse_answer(wire, record->rrtype, record->ttl, record->rd_length, header_at,
                              rdata_end, meta)) {
                return std::nullopt;
            }
            parsed_answers += 1;
        } else if (index < answer_count + authority_count) {
            if (record->rrtype != kTypeOpt &&
                (meta.rcode == kRcodeNameError || parsed_answers == 0)) {
                const auto offset_value = to_offset(header_at + 4);
                if (!offset_value.has_value()) {
                    return std::nullopt;
                }
                meta.authority_ttl_offsets.push_back(*offset_value);
            }
            if (record->rrtype == kTypeSoa && !first_soa.has_value()) {
                auto soa = parse_soa(wire, record->ttl, record->rd_length, rdata, rdata_end);
                if (!soa.has_value()) {
                    return std::nullopt;
                }
                first_soa = soa;
            }
        }
        collect_alias_target(wire, unpacked->first, record->rrtype, rdata, rdata_end, aliases);
        offset = rdata_end;
    }
    if (offset != wire.size()) {
        return std::nullopt;
    }
    meta.answer_count = static_cast<uint16_t>(parsed_answers);
    meta.chain_targets = reachable_targets(qnames, aliases);

    if (first_soa.has_value()) {
        uint32_t ttl = first_soa->second;
        if (ttl == 0 || (first_soa->first > 0 && first_soa->first < ttl)) {
            ttl = first_soa->first;
        }
        meta.negative_ttl = ttl;
        if (!meta.min_ttl.has_value()) {
            meta.min_ttl = ttl;
        }
    }

    meta.blocked = !meta.ips.empty();
    if (meta.blocked) {
        for (const auto& text : meta.ips) {
            if (!is_unspecified_or_loopback(text)) {
                meta.blocked = false;
                break;
            }
        }
    }
    meta.resolved_ips.clear();
    for (size_t index = 0; index < meta.ips.size(); ++index) {
        if (index > 0) {
            meta.resolved_ips.push_back(',');
        }
        meta.resolved_ips += meta.ips[index];
    }
    return meta;
}

std::optional<std::vector<uint8_t>> patch_response(std::span<const uint8_t> wire,
                                                   std::span<const uint16_t> offsets,
                                                   uint16_t query_id, uint32_t ttl) {
    std::vector<uint8_t> patched(wire.size(), 0);
    if (!patch_response_into(wire, offsets, query_id, ttl, patched)) {
        return std::nullopt;
    }
    return patched;
}

bool patch_response_into(std::span<const uint8_t> wire, std::span<const uint16_t> offsets,
                         uint16_t query_id, uint32_t ttl, std::span<uint8_t> out) {
    if (wire.size() < 12 || out.size() < wire.size()) {
        return false;
    }
    std::copy(wire.begin(), wire.end(), out.begin());
    out[0] = static_cast<uint8_t>(query_id >> 8);
    out[1] = static_cast<uint8_t>(query_id & 0xff);
    for (uint16_t offset : offsets) {
        const size_t start = offset;
        if (start + 4 <= wire.size()) {
            out[start] = static_cast<uint8_t>(ttl >> 24);
            out[start + 1] = static_cast<uint8_t>((ttl >> 16) & 0xff);
            out[start + 2] = static_cast<uint8_t>((ttl >> 8) & 0xff);
            out[start + 3] = static_cast<uint8_t>(ttl & 0xff);
        }
    }
    return true;
}

}  // namespace diting::dns_wire
