#include "kernels/dns_wire/dns_wire.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/unicode.hpp"
#include "kernels/name/name.hpp"

namespace diting::dns_wire {
namespace {

constexpr size_t kMaxCompressionPointers = 126;
constexpr size_t kMaxReadLabels = 127;
constexpr size_t kMaxReadPointers = 8;
constexpr size_t kMaxReadJoined = 768;

void push_escaped(std::string& text, uint8_t byte) {
    const bool escaped_char = byte == '.' || byte == ' ' || byte == '\'' || byte == '@' ||
                              byte == ';' || byte == '(' || byte == ')' || byte == '"' ||
                              byte == '\\';
    if (escaped_char) {
        text.push_back('\\');
        text.push_back(static_cast<char>(byte));
    } else if (!(byte >= ' ' && byte <= '~')) {
        text.push_back('\\');
        text.push_back(static_cast<char>('0' + byte / 100));
        text.push_back(static_cast<char>('0' + (byte / 10) % 10));
        text.push_back(static_cast<char>('0' + byte % 10));
    } else {
        text.push_back(static_cast<char>(byte));
    }
}

std::optional<size_t> walk_name_labels(std::span<const uint8_t> wire, size_t start, size_t limit,
                                       bool allow_pointers,
                                       const std::function<void(std::span<const uint8_t>)>& on_label) {
    const size_t effective_limit = std::min(limit, wire.size());
    size_t offset = start;
    int32_t budget = kMaxNameWireOctets;
    size_t pointers = 0;
    std::optional<size_t> consumed;

    while (true) {
        if (offset >= effective_limit) {
            return std::nullopt;
        }
        const size_t byte = wire[offset];
        offset += 1;
        switch (byte & 0xc0) {
            case 0x00: {
                if (byte == 0) {
                    if (!consumed.has_value()) {
                        consumed = offset;
                    }
                    return consumed;
                }
                if (offset + byte > effective_limit) {
                    return std::nullopt;
                }
                budget -= static_cast<int32_t>(byte + 1);
                if (budget <= 0) {
                    return std::nullopt;
                }
                on_label(wire.subspan(offset, byte));
                offset += byte;
                break;
            }
            case 0xc0: {
                if (!allow_pointers || offset >= effective_limit) {
                    return std::nullopt;
                }
                const size_t low = wire[offset];
                offset += 1;
                if (!consumed.has_value()) {
                    consumed = offset;
                }
                pointers += 1;
                if (pointers > kMaxCompressionPointers) {
                    return std::nullopt;
                }
                offset = ((byte & 0x3f) << 8) | low;
                break;
            }
            default:
                return std::nullopt;
        }
    }
}

std::optional<std::pair<std::string, size_t>> unpack_name_with(std::span<const uint8_t> wire,
                                                               size_t start, size_t limit,
                                                               bool allow_pointers) {
    std::string text;
    const auto consumed = walk_name_labels(
        wire, start, limit, allow_pointers, [&text](std::span<const uint8_t> label) {
            for (uint8_t byte : label) {
                push_escaped(text, byte);
            }
            text.push_back('.');
        });
    if (!consumed.has_value()) {
        return std::nullopt;
    }
    if (text.empty()) {
        text.push_back('.');
    }
    return std::make_pair(std::move(text), *consumed);
}

bool is_ascii_span(std::span<const uint8_t> bytes) noexcept {
    for (uint8_t byte : bytes) {
        if (byte >= 0x80) {
            return false;
        }
    }
    return true;
}

}  // namespace

std::optional<std::pair<std::string, size_t>> read_name(std::span<const uint8_t> wire,
                                                        size_t start, size_t limit) {
    const size_t effective_limit = std::min(limit, wire.size());
    std::vector<uint8_t> joined;
    std::optional<size_t> next;
    size_t offset = start;
    size_t jumps = 0;
    size_t labels = 0;

    while (true) {
        if (offset >= effective_limit) {
            return std::nullopt;
        }
        const size_t length = wire[offset];
        offset += 1;
        if (length == 0) {
            break;
        }
        if (length >= 0xc0) {
            if (offset >= effective_limit || jumps >= kMaxReadPointers) {
                return std::nullopt;
            }
            const size_t pointer = ((length & 0x3f) << 8) | wire[offset];
            offset += 1;
            if (!next.has_value()) {
                next = offset;
            }
            if (pointer >= effective_limit) {
                return std::nullopt;
            }
            offset = pointer;
            jumps += 1;
            continue;
        }
        if (length > 63 || offset + length > effective_limit) {
            return std::nullopt;
        }
        labels += 1;
        if (labels > kMaxReadLabels) {
            return std::nullopt;
        }
        if (!joined.empty()) {
            joined.push_back('.');
        }
        for (size_t index = 0; index < length; ++index) {
            const uint8_t byte = wire[offset + index];
            if (byte < 0x80 && name::dns_label_class(byte) > 1) {
                return std::nullopt;
            }
            joined.push_back(byte);
        }
        if (joined.size() > kMaxReadJoined) {
            return std::nullopt;
        }
        offset += length;
    }

    const size_t next_offset = next.value_or(offset);
    if (joined.empty()) {
        return std::make_pair(std::string{}, next_offset);
    }
    if (is_ascii_span(joined)) {
        if (joined.size() > 253) {
            return std::nullopt;
        }
        std::string text(joined.begin(), joined.end());
        for (char& ch : text) {
            if (ch >= 'A' && ch <= 'Z') {
                ch = static_cast<char>(ch + 32);
            }
        }
        if (!name::valid_parsed_name(text)) {
            return std::nullopt;
        }
        return std::make_pair(std::move(text), next_offset);
    }
    auto punycode = name::to_punycode_name(std::span<const uint8_t>(joined));
    if (!punycode.has_value()) {
        return std::nullopt;
    }
    return std::make_pair(std::move(*punycode), next_offset);
}

std::optional<std::pair<std::string, size_t>> unpack_name(std::span<const uint8_t> wire,
                                                          size_t start, size_t limit) {
    return unpack_name_with(wire, start, limit, true);
}

std::optional<std::pair<std::string, size_t>> unpack_name_uncompressed(
    std::span<const uint8_t> wire, size_t start, size_t limit) {
    return unpack_name_with(wire, start, limit, false);
}

std::optional<size_t> skip_name(std::span<const uint8_t> wire, size_t start, size_t limit) {
    return walk_name_labels(wire, start, limit, true, [](std::span<const uint8_t>) {});
}

std::optional<size_t> scan_name_wire(std::span<const uint8_t> wire, size_t start) {
    size_t offset = start;
    while (true) {
        if (offset >= wire.size()) {
            return std::nullopt;
        }
        const size_t length = wire[offset];
        offset += 1;
        if (length == 0) {
            return offset;
        }
        if (length >= 0xc0) {
            if (offset >= wire.size()) {
                return std::nullopt;
            }
            return offset + 1;
        }
        if (length > 63 || offset + length > wire.size()) {
            return std::nullopt;
        }
        offset += length;
    }
}

bool pack_name(std::string_view name, std::vector<uint8_t>& out) {
    const size_t start = out.size();
    if (name == ".") {
        out.push_back(0);
        return true;
    }
    const auto bytes = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(name.data()),
                                                name.size());
    std::vector<uint8_t> label;
    label.reserve(64);
    size_t index = 0;
    bool closed = false;
    auto flush = [&]() -> bool {
        if (label.empty() || label.size() > 63) {
            return false;
        }
        out.push_back(static_cast<uint8_t>(label.size()));
        out.insert(out.end(), label.begin(), label.end());
        label.clear();
        closed = true;
        return true;
    };

    while (index < bytes.size()) {
        const uint8_t byte = bytes[index];
        if (byte == '\\') {
            index += 1;
            if (index >= bytes.size()) {
                out.resize(start);
                return false;
            }
            const uint8_t escaped = bytes[index];
            if (escaped >= '0' && escaped <= '9') {
                if (index + 2 >= bytes.size()) {
                    out.resize(start);
                    return false;
                }
                const auto digits = bytes.subspan(index, 3);
                for (uint8_t digit : digits) {
                    if (digit < '0' || digit > '9') {
                        out.resize(start);
                        return false;
                    }
                }
                const uint32_t value = static_cast<uint32_t>(digits[0] - '0') * 100 +
                                       static_cast<uint32_t>(digits[1] - '0') * 10 +
                                       static_cast<uint32_t>(digits[2] - '0');
                if (value > 255) {
                    out.resize(start);
                    return false;
                }
                label.push_back(static_cast<uint8_t>(value));
                index += 3;
            } else {
                label.push_back(escaped);
                index += 1;
            }
            continue;
        }
        if (byte == '.') {
            if (!flush()) {
                out.resize(start);
                return false;
            }
            index += 1;
            continue;
        }
        label.push_back(byte);
        index += 1;
    }

    if (!label.empty()) {
        if (!flush()) {
            out.resize(start);
            return false;
        }
    } else if (!closed) {
        out.resize(start);
        return false;
    }
    out.push_back(0);
    if (out.size() - start > static_cast<size_t>(kMaxNameWireOctets)) {
        out.resize(start);
        return false;
    }
    return true;
}

}  // namespace diting::dns_wire
