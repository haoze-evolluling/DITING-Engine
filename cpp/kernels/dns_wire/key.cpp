#include "kernels/dns_wire/dns_wire.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace diting::dns_wire {
namespace {

constexpr size_t kMaxKeyPointerJumps = 64;

bool push_byte(std::span<uint8_t> out, size_t& length, uint8_t byte) noexcept {
    if (length >= out.size()) {
        return false;
    }
    out[length] = byte;
    length += 1;
    return true;
}

bool push_decimal(std::span<uint8_t> out, size_t& length, uint16_t value) noexcept {
    std::array<uint8_t, 5> digits{};
    size_t count = 0;
    uint16_t remaining = value;
    while (true) {
        digits[count] = static_cast<uint8_t>('0' + (remaining % 10));
        count += 1;
        remaining = static_cast<uint16_t>(remaining / 10);
        if (remaining == 0) {
            break;
        }
    }
    while (count > 0) {
        count -= 1;
        if (!push_byte(out, length, digits[count])) {
            return false;
        }
    }
    return true;
}

}  // namespace

std::optional<KeyParts> write_question_key(std::span<const uint8_t> wire, std::span<uint8_t> out) {
    if (wire.size() < 12) {
        return std::nullopt;
    }
    const auto question_count = read_u16(wire, 4);
    if (!question_count.has_value() || *question_count != 1) {
        return std::nullopt;
    }

    size_t length_written = 0;
    size_t current = 12;
    std::optional<size_t> end;
    size_t jumps = 0;

    while (true) {
        if (current >= wire.size()) {
            return std::nullopt;
        }
        const size_t length = wire[current];
        if (length == 0) {
            if (!end.has_value()) {
                end = current + 1;
            }
            break;
        }
        if ((length & 0xc0) == 0xc0) {
            if (current + 2 > wire.size()) {
                return std::nullopt;
            }
            if (!end.has_value()) {
                end = current + 2;
            }
            jumps += 1;
            if (jumps > kMaxKeyPointerJumps) {
                return std::nullopt;
            }
            const auto pointer = read_u16(wire, current);
            if (!pointer.has_value()) {
                return std::nullopt;
            }
            current = static_cast<size_t>(*pointer & 0x3fff);
            continue;
        }
        if ((length & 0xc0) != 0) {
            return std::nullopt;
        }
        current += 1;
        if (current + length > wire.size()) {
            return std::nullopt;
        }
        if (length_written > 0 && !push_byte(out, length_written, '.')) {
            return std::nullopt;
        }
        for (size_t index = 0; index < length; ++index) {
            uint8_t byte = wire[current + index];
            if (byte >= 'A' && byte <= 'Z') {
                byte = static_cast<uint8_t>(byte + 32);
            }
            if (!push_byte(out, length_written, byte)) {
                return std::nullopt;
            }
        }
        current += length;
    }

    if (!end.has_value()) {
        return std::nullopt;
    }
    const size_t name_len = length_written;
    const auto qtype_value = read_u16(wire, *end);
    const auto qclass_value = read_u16(wire, *end + 2);
    if (!qtype_value || !qclass_value) {
        return std::nullopt;
    }
    if (!push_byte(out, length_written, ':') ||
        !push_decimal(out, length_written, *qtype_value) ||
        !push_byte(out, length_written, ':') ||
        !push_decimal(out, length_written, *qclass_value)) {
        return std::nullopt;
    }
    return KeyParts{length_written, name_len, *qtype_value, *qclass_value};
}

std::optional<QuestionKey> question_key(std::span<const uint8_t> wire) {
    std::array<uint8_t, kMaxKeyLen> buffer{};
    const auto parts = write_question_key(wire, buffer);
    if (!parts.has_value()) {
        return std::nullopt;
    }
    QuestionKey result;
    result.key.assign(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(parts->key_len));
    result.name_len = parts->name_len;
    result.qtype = parts->qtype;
    result.qclass = parts->qclass;
    return result;
}

}  // namespace diting::dns_wire
