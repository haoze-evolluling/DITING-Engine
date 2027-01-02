#include "kernels/dns_wire/dns_wire.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "common/unicode.hpp"

namespace diting::dns_wire {
namespace {

constexpr uint16_t kFlagTc = 0x0200;

std::optional<size_t> checked_add(size_t left, size_t right) noexcept {
    if (left > static_cast<size_t>(-1) - right) {
        return std::nullopt;
    }
    return left + right;
}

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

bool is_cont(uint8_t byte) noexcept {
    return byte >= 0x80 && byte <= 0xbf;
}

void append_replacement(std::string& out) {
    unicode::append_utf8(out, 0xFFFD);
}

std::string from_utf8_lossy(std::span<const uint8_t> data) {
    std::string out;
    size_t pos = 0;
    while (pos < data.size()) {
        const uint8_t first = data[pos];
        if (first < 0x80) {
            out.push_back(static_cast<char>(first));
            pos += 1;
            continue;
        }
        if (first >= 0xc2 && first <= 0xdf) {
            if (pos + 1 >= data.size()) {
                append_replacement(out);
                pos = data.size();
                break;
            }
            if (!is_cont(data[pos + 1])) {
                append_replacement(out);
                pos += 1;
                continue;
            }
            out.append(reinterpret_cast<const char*>(data.data() + pos), 2);
            pos += 2;
            continue;
        }
        if (first >= 0xe0 && first <= 0xef) {
            if (pos + 1 >= data.size()) {
                append_replacement(out);
                pos = data.size();
                break;
            }
            const uint8_t second = data[pos + 1];
            const bool second_ok =
                first == 0xe0 ? (second >= 0xa0 && second <= 0xbf)
                : first == 0xed ? (second >= 0x80 && second <= 0x9f)
                                : is_cont(second);
            if (!second_ok) {
                append_replacement(out);
                pos += 1;
                continue;
            }
            if (pos + 2 >= data.size()) {
                append_replacement(out);
                pos = data.size();
                break;
            }
            if (!is_cont(data[pos + 2])) {
                append_replacement(out);
                pos += 2;
                continue;
            }
            out.append(reinterpret_cast<const char*>(data.data() + pos), 3);
            pos += 3;
            continue;
        }
        if (first >= 0xf0 && first <= 0xf4) {
            if (pos + 1 >= data.size()) {
                append_replacement(out);
                pos = data.size();
                break;
            }
            const uint8_t second = data[pos + 1];
            const bool second_ok =
                first == 0xf0 ? (second >= 0x90 && second <= 0xbf)
                : first == 0xf4 ? (second >= 0x80 && second <= 0x8f)
                                : is_cont(second);
            if (!second_ok) {
                append_replacement(out);
                pos += 1;
                continue;
            }
            if (pos + 2 >= data.size()) {
                append_replacement(out);
                pos = data.size();
                break;
            }
            if (!is_cont(data[pos + 2])) {
                append_replacement(out);
                pos += 2;
                continue;
            }
            if (pos + 3 >= data.size()) {
                append_replacement(out);
                pos = data.size();
                break;
            }
            if (!is_cont(data[pos + 3])) {
                append_replacement(out);
                pos += 3;
                continue;
            }
            out.append(reinterpret_cast<const char*>(data.data() + pos), 4);
            pos += 4;
            continue;
        }
        append_replacement(out);
        pos += 1;
    }
    return out;
}

std::vector<uint8_t> edns_option_data(const EdnsOption& option) {
    return std::visit(
        [](const auto& value) -> std::vector<uint8_t> {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, EcsOption>) {
                std::vector<uint8_t> data;
                data.reserve(4 + value.address.size());
                push_u16(data, value.family);
                data.push_back(value.source_prefix);
                data.push_back(value.scope_prefix);
                data.insert(data.end(), value.address.begin(), value.address.end());
                return data;
            } else if constexpr (std::is_same_v<T, EdeOption>) {
                std::vector<uint8_t> data;
                data.reserve(2 + value.text.size());
                push_u16(data, value.code);
                data.insert(data.end(), value.text.begin(), value.text.end());
                return data;
            } else if constexpr (std::is_same_v<T, UnknownOption>) {
                return value.data;
            } else {
                return value.data;
            }
        },
        option.value());
}

struct OptSpan {
    uint16_t udp_size = 0;
    uint32_t ttl = 0;
    size_t rdlen_offset = 0;
    size_t rdata_start = 0;
    size_t rdata_end = 0;
    size_t record_start = 0;
    size_t record_end = 0;
};

struct Walk {
    uint16_t question_count = 0;
    size_t question_end = 0;
    std::optional<OptSpan> opt;
};

std::optional<Walk> walk(std::span<const uint8_t> wire) {
    const auto header = parse_header(wire);
    if (!header.has_value()) {
        return std::nullopt;
    }
    size_t offset = 12;
    for (size_t index = 0; index < header->question_count; ++index) {
        const auto next = skip_name(wire, offset, wire.size());
        if (!next.has_value()) {
            return std::nullopt;
        }
        const auto next_offset = checked_add(*next, 4);
        if (!next_offset.has_value() || *next_offset > wire.size()) {
            return std::nullopt;
        }
        offset = *next_offset;
    }
    const size_t question_end = offset;
    const size_t additional_start =
        static_cast<size_t>(header->answer_count) + header->authority_count;
    const size_t total = additional_start + header->additional_count;
    std::optional<OptSpan> opt;
    for (size_t index = 0; index < total; ++index) {
        const size_t record_start = offset;
        const auto name_end = skip_name(wire, offset, wire.size());
        if (!name_end.has_value()) {
            return std::nullopt;
        }
        const auto record = read_record_header(wire, *name_end);
        if (!record.has_value()) {
            return std::nullopt;
        }
        const auto rdata_start = checked_add(*name_end, kRecordHeaderLen);
        if (!rdata_start.has_value()) {
            return std::nullopt;
        }
        const auto rdata_end = checked_add(*rdata_start, record->rd_length);
        if (!rdata_end.has_value() || *rdata_end > wire.size()) {
            return std::nullopt;
        }
        if (index >= additional_start && record->rrtype == kTypeOpt && !opt.has_value()) {
            opt = OptSpan{record->class_, record->ttl, *name_end + 8, *rdata_start, *rdata_end,
                          record_start, *rdata_end};
        }
        offset = *rdata_end;
    }
    return Walk{header->question_count, question_end, opt};
}

std::optional<EdnsOption> decode_option(uint16_t code, std::span<const uint8_t> data) {
    switch (code) {
        case kOptionEcs: {
            if (data.size() < 4) {
                return std::nullopt;
            }
            const auto family = read_u16(data, 0);
            if (!family.has_value()) {
                return std::nullopt;
            }
            return EdnsOption::ecs(EcsOption{*family, data[2], data[3],
                                             std::vector<uint8_t>(data.begin() + 4, data.end())});
        }
        case kOptionEde: {
            if (data.size() < 2) {
                return std::nullopt;
            }
            const auto code_value = read_u16(data, 0);
            if (!code_value.has_value()) {
                return std::nullopt;
            }
            return EdnsOption::ede(
                EdeOption{*code_value, from_utf8_lossy(data.subspan(2))});
        }
        case kOptionPadding:
            return EdnsOption::padding(std::vector<uint8_t>(data.begin(), data.end()));
        case kOptionNsid:
            return EdnsOption::nsid(std::vector<uint8_t>(data.begin(), data.end()));
        case kOptionCookie:
            return EdnsOption::cookie(std::vector<uint8_t>(data.begin(), data.end()));
        default:
            return EdnsOption::unknown(code, std::vector<uint8_t>(data.begin(), data.end()));
    }
}

std::optional<std::vector<EdnsOption>> decode_options_impl(std::span<const uint8_t> data) {
    std::vector<EdnsOption> options;
    while (!data.empty()) {
        const auto code = read_u16(data, 0);
        const auto length = read_u16(data, 2);
        if (!code || !length) {
            return std::nullopt;
        }
        const size_t len = *length;
        if (data.size() < 4 + len) {
            return std::nullopt;
        }
        auto option = decode_option(*code, data.subspan(4, len));
        if (!option.has_value()) {
            return std::nullopt;
        }
        options.push_back(std::move(*option));
        data = data.subspan(4 + len);
    }
    return options;
}

}  // namespace

namespace detail {

std::optional<std::vector<EdnsOption>> decode_options(std::span<const uint8_t> data) {
    return decode_options_impl(data);
}

}  // namespace detail

EcsOption EcsOption::from_ip(const ip::Address& address, uint8_t source_prefix,
                             uint8_t scope_prefix) {
    if (const auto* v4 = std::get_if<ip::V4>(&address); v4 != nullptr) {
        const uint8_t source = std::min<uint8_t>(source_prefix, 32);
        const uint8_t scope = std::min<uint8_t>(scope_prefix, 32);
        const size_t keep = (static_cast<size_t>(source) + 7) / 8;
        return EcsOption{1, source, scope,
                         std::vector<uint8_t>(v4->octets.begin(),
                                              v4->octets.begin() + static_cast<std::ptrdiff_t>(keep))};
    }
    const auto& v6 = std::get<ip::V6>(address);
    const uint8_t source = std::min<uint8_t>(source_prefix, 128);
    const uint8_t scope = std::min<uint8_t>(scope_prefix, 128);
    const size_t keep = (static_cast<size_t>(source) + 7) / 8;
    return EcsOption{2, source, scope,
                     std::vector<uint8_t>(v6.octets.begin(),
                                          v6.octets.begin() + static_cast<std::ptrdiff_t>(keep))};
}

uint16_t EdnsOption::code() const noexcept {
    return std::visit(
        [](const auto& value) -> uint16_t {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, EcsOption>) {
                return kOptionEcs;
            } else if constexpr (std::is_same_v<T, EdeOption>) {
                return kOptionEde;
            } else if constexpr (std::is_same_v<T, PaddingOption>) {
                return kOptionPadding;
            } else if constexpr (std::is_same_v<T, NsidOption>) {
                return kOptionNsid;
            } else if constexpr (std::is_same_v<T, CookieOption>) {
                return kOptionCookie;
            } else {
                return value.code;
            }
        },
        value_);
}

bool EdnsOption::encode(std::vector<uint8_t>& out) const {
    const auto data = edns_option_data(*this);
    if (data.size() > 0xffff) {
        return false;
    }
    push_u16(out, code());
    push_u16(out, static_cast<uint16_t>(data.size()));
    out.insert(out.end(), data.begin(), data.end());
    return true;
}

bool OptBuilder::encode(std::vector<uint8_t>& out) const {
    std::vector<uint8_t> rdata;
    for (const auto& option : options) {
        if (!option.encode(rdata)) {
            return false;
        }
    }
    if (rdata.size() > 0xffff) {
        return false;
    }
    out.push_back(0);
    push_u16(out, kTypeOpt);
    push_u16(out, udp_size);
    const uint32_t ttl = (static_cast<uint32_t>(ext_rcode) << 24) |
                         (static_cast<uint32_t>(version) << 16) |
                         (do_bit ? 0x8000u : 0u) | static_cast<uint32_t>(z & 0x7fff);
    push_u32(out, ttl);
    push_u16(out, static_cast<uint16_t>(rdata.size()));
    out.insert(out.end(), rdata.begin(), rdata.end());
    return true;
}

std::optional<OptInfo> parse_opt(std::span<const uint8_t> wire) {
    const auto walked = walk(wire);
    if (!walked.has_value() || !walked->opt.has_value()) {
        return std::nullopt;
    }
    const auto& opt = *walked->opt;
    auto options =
        decode_options_impl(wire.subspan(opt.rdata_start, opt.rdata_end - opt.rdata_start));
    if (!options.has_value()) {
        return std::nullopt;
    }
    return OptInfo{opt.udp_size,
                   static_cast<uint8_t>(opt.ttl >> 24),
                   static_cast<uint8_t>(opt.ttl >> 16),
                   (opt.ttl & 0x8000) != 0,
                   static_cast<uint16_t>(opt.ttl & 0x7fff),
                   std::move(*options)};
}

bool pad_to_block(std::vector<uint8_t>& message, size_t block) {
    if (block == 0) {
        return false;
    }
    const auto walked = walk(message);
    if (!walked.has_value() || !walked->opt.has_value()) {
        return false;
    }
    const auto& opt = *walked->opt;
    std::vector<uint8_t> rebuilt;
    auto data = std::span<const uint8_t>(message).subspan(opt.rdata_start,
                                                          opt.rdata_end - opt.rdata_start);
    while (!data.empty()) {
        if (data.size() < 4) {
            return false;
        }
        const auto code = read_u16(data, 0);
        const auto length = read_u16(data, 2);
        if (!code || !length) {
            return false;
        }
        const size_t len = *length;
        if (data.size() < 4 + len) {
            return false;
        }
        if (*code != kOptionPadding) {
            rebuilt.insert(rebuilt.end(), data.begin(),
                           data.begin() + static_cast<std::ptrdiff_t>(4 + len));
        }
        data = data.subspan(4 + len);
    }
    const size_t suffix_len = message.size() - opt.rdata_end;
    const size_t base = opt.rdata_start + rebuilt.size() + suffix_len;
    const size_t pad_len = (block - (base + 4) % block) % block;
    if (pad_len > 0xffff) {
        return false;
    }
    const size_t new_rdlen = rebuilt.size() + 4 + pad_len;
    if (new_rdlen > 0xffff) {
        return false;
    }
    std::vector<uint8_t> out;
    out.reserve(base + 4 + pad_len);
    out.insert(out.end(), message.begin(),
               message.begin() + static_cast<std::ptrdiff_t>(opt.rdata_start));
    out.insert(out.end(), rebuilt.begin(), rebuilt.end());
    push_u16(out, kOptionPadding);
    push_u16(out, static_cast<uint16_t>(pad_len));
    out.resize(out.size() + pad_len, 0);
    out.insert(out.end(), message.begin() + static_cast<std::ptrdiff_t>(opt.rdata_end),
               message.end());
    out[opt.rdlen_offset] = static_cast<uint8_t>(new_rdlen >> 8);
    out[opt.rdlen_offset + 1] = static_cast<uint8_t>(new_rdlen & 0xff);
    message = std::move(out);
    return true;
}

bool truncate_udp(std::vector<uint8_t>& message, size_t max) {
    if (message.size() <= max) {
        return false;
    }
    const auto walked = walk(message);
    if (!walked.has_value()) {
        return false;
    }
    std::optional<std::span<const uint8_t>> opt_bytes;
    if (walked->opt.has_value()) {
        const auto& opt = *walked->opt;
        opt_bytes = std::span<const uint8_t>(message).subspan(
            opt.record_start, opt.record_end - opt.record_start);
    }
    const bool keep_opt =
        opt_bytes.has_value() && walked->question_end + opt_bytes->size() <= max;
    std::vector<uint8_t> out;
    out.reserve(std::min(max, message.size()));
    out.insert(out.end(), message.begin(),
               message.begin() + static_cast<std::ptrdiff_t>(walked->question_end));
    if (opt_bytes.has_value() && keep_opt) {
        out.insert(out.end(), opt_bytes->begin(), opt_bytes->end());
    }
    if (out.size() > max) {
        return false;
    }
    const auto existing_flags = read_u16(message, 2);
    const uint16_t flags = (existing_flags.value_or(0)) | kFlagTc;
    out[2] = static_cast<uint8_t>(flags >> 8);
    out[3] = static_cast<uint8_t>(flags & 0xff);
    out[4] = static_cast<uint8_t>(walked->question_count >> 8);
    out[5] = static_cast<uint8_t>(walked->question_count & 0xff);
    out[6] = 0;
    out[7] = 0;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = keep_opt ? 1 : 0;
    message = std::move(out);
    return true;
}

}  // namespace diting::dns_wire
