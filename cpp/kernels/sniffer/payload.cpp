#include "kernels/sniffer/sniffer.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace diting::sniffer {

std::vector<uint8_t> encode_payload(uint8_t kind, std::span<const uint8_t> host) {
    std::vector<uint8_t> out;
    out.reserve(6 + host.size());
    out.push_back(kLayoutVersion);
    out.push_back(kind);
    const auto length = static_cast<uint32_t>(host.size());
    out.push_back(static_cast<uint8_t>(length & 0xFF));
    out.push_back(static_cast<uint8_t>((length >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((length >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((length >> 24) & 0xFF));
    out.insert(out.end(), host.begin(), host.end());
    return out;
}

std::optional<DecodedPayload> decode_payload(std::span<const uint8_t> data) {
    if (data.size() < 6) {
        return std::nullopt;
    }
    if (data[0] != kLayoutVersion) {
        return std::nullopt;
    }
    const uint8_t kind = data[1];
    if (kind > kKindHttp) {
        return std::nullopt;
    }
    const size_t declared = static_cast<size_t>(data[2]) |
                            (static_cast<size_t>(data[3]) << 8) |
                            (static_cast<size_t>(data[4]) << 16) |
                            (static_cast<size_t>(data[5]) << 24);
    if (declared != data.size() - 6) {
        return std::nullopt;
    }
    return DecodedPayload{kind, data.subspan(6)};
}

}  // namespace diting::sniffer
