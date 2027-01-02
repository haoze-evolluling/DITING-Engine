#include "kernels/dns_wire/dns_wire.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace diting::dns_wire {

std::optional<uint16_t> read_u16(std::span<const uint8_t> wire, size_t offset) {
    if (offset > wire.size() || wire.size() - offset < 2) {
        return std::nullopt;
    }
    return static_cast<uint16_t>((static_cast<uint16_t>(wire[offset]) << 8) | wire[offset + 1]);
}

std::optional<uint32_t> read_u32(std::span<const uint8_t> wire, size_t offset) {
    if (offset > wire.size() || wire.size() - offset < 4) {
        return std::nullopt;
    }
    return (static_cast<uint32_t>(wire[offset]) << 24) |
           (static_cast<uint32_t>(wire[offset + 1]) << 16) |
           (static_cast<uint32_t>(wire[offset + 2]) << 8) |
           static_cast<uint32_t>(wire[offset + 3]);
}

std::optional<RecordHeader> read_record_header(std::span<const uint8_t> wire, size_t offset) {
    const auto rrtype = read_u16(wire, offset);
    if (!rrtype.has_value()) {
        return std::nullopt;
    }
    const auto class_value = read_u16(wire, offset + 2);
    if (!class_value.has_value()) {
        return std::nullopt;
    }
    const auto ttl = read_u32(wire, offset + 4);
    if (!ttl.has_value()) {
        return std::nullopt;
    }
    const auto rd_length = read_u16(wire, offset + 8);
    if (!rd_length.has_value()) {
        return std::nullopt;
    }
    return RecordHeader{*rrtype, *class_value, *ttl, *rd_length};
}

}  // namespace diting::dns_wire
