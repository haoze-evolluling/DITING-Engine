#include "kernels/dns_wire/dns_wire.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace diting::dns_wire {
namespace {

constexpr size_t kMaxLabelLen = 63;
constexpr size_t kMaxPointerOffset = 0x3fff;

uint8_t ascii_lower(uint8_t byte) noexcept {
    if (byte >= 'A' && byte <= 'Z') {
        return static_cast<uint8_t>(byte + 32);
    }
    return byte;
}

std::optional<std::vector<std::vector<uint8_t>>> parse_labels(std::string_view name) {
    if (name == ".") {
        return std::vector<std::vector<uint8_t>>{};
    }
    if (name.empty()) {
        return std::nullopt;
    }
    const auto bytes = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(name.data()),
                                                name.size());
    std::vector<std::vector<uint8_t>> labels;
    std::vector<uint8_t> label;
    size_t index = 0;
    bool closed = false;
    while (index < bytes.size()) {
        const uint8_t byte = bytes[index];
        if (byte == '\\') {
            index += 1;
            if (index >= bytes.size()) {
                return std::nullopt;
            }
            const uint8_t escaped = bytes[index];
            if (escaped >= '0' && escaped <= '9') {
                if (index + 2 >= bytes.size()) {
                    return std::nullopt;
                }
                const auto digits = bytes.subspan(index, 3);
                for (uint8_t digit : digits) {
                    if (digit < '0' || digit > '9') {
                        return std::nullopt;
                    }
                }
                const uint32_t value = static_cast<uint32_t>(digits[0] - '0') * 100 +
                                       static_cast<uint32_t>(digits[1] - '0') * 10 +
                                       static_cast<uint32_t>(digits[2] - '0');
                if (value > 255) {
                    return std::nullopt;
                }
                label.push_back(static_cast<uint8_t>(value));
                index += 3;
            } else {
                label.push_back(escaped);
                index += 1;
            }
            if (label.size() > kMaxLabelLen) {
                return std::nullopt;
            }
            continue;
        }
        if (byte == '.') {
            if (label.empty()) {
                return std::nullopt;
            }
            labels.push_back(std::move(label));
            label.clear();
            closed = true;
            index += 1;
            continue;
        }
        label.push_back(byte);
        if (label.size() > kMaxLabelLen) {
            return std::nullopt;
        }
        index += 1;
    }
    if (!label.empty()) {
        labels.push_back(std::move(label));
    } else if (!closed) {
        return std::nullopt;
    }
    return labels;
}

}  // namespace

bool NameWriter::write_name(std::vector<uint8_t>& out, std::string_view name) {
    auto labels_opt = parse_labels(name);
    if (!labels_opt.has_value()) {
        return false;
    }
    const auto& labels = *labels_opt;
    size_t wire_len = 1;
    for (const auto& label : labels) {
        wire_len += label.size() + 1;
    }
    if (wire_len > static_cast<size_t>(kMaxNameWireOctets)) {
        return false;
    }

    std::vector<std::vector<uint8_t>> keys(labels.size() + 1);
    keys[labels.size()].push_back(0);
    for (size_t index = labels.size(); index-- > 0;) {
        std::vector<uint8_t> key;
        key.reserve(labels[index].size() + 1 + keys[index + 1].size());
        key.push_back(static_cast<uint8_t>(labels[index].size()));
        for (uint8_t byte : labels[index]) {
            key.push_back(ascii_lower(byte));
        }
        key.insert(key.end(), keys[index + 1].begin(), keys[index + 1].end());
        keys[index] = std::move(key);
    }

    size_t match_at = labels.size();
    std::optional<uint16_t> match_offset;
    for (size_t index = 0; index < labels.size(); ++index) {
        const std::string key(keys[index].begin(), keys[index].end());
        const auto found = offsets_.find(key);
        if (found != offsets_.end()) {
            match_at = index;
            match_offset = found->second;
            break;
        }
    }

    const size_t start = out.size();
    for (size_t index = 0; index < match_at; ++index) {
        if (out.size() <= kMaxPointerOffset) {
            std::string key(keys[index].begin(), keys[index].end());
            offsets_.try_emplace(std::move(key), static_cast<uint16_t>(out.size()));
        }
        out.push_back(static_cast<uint8_t>(labels[index].size()));
        out.insert(out.end(), labels[index].begin(), labels[index].end());
    }
    if (match_offset.has_value()) {
        out.push_back(static_cast<uint8_t>(0xc0 | ((*match_offset >> 8) & 0xff)));
        out.push_back(static_cast<uint8_t>(*match_offset & 0xff));
    } else {
        out.push_back(0);
    }
    const size_t written = out.size() - start;
    if (written > static_cast<size_t>(kMaxNameWireOctets)) {
        out.resize(start);
        return false;
    }
    return true;
}

bool encode_name(std::vector<uint8_t>& out, std::string_view name) {
    NameWriter writer;
    return writer.write_name(out, name);
}

}  // namespace diting::dns_wire
