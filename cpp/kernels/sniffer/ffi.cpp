#include "common/export.hpp"
#include "common/ffi_abi.hpp"
#include "kernels/sniffer/sniffer.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace diting::sniffer {

}  // namespace diting::sniffer

extern "C" {

DITING_EXPORT uint32_t diting_sniffer_abi_version() noexcept {
    try {
        return diting::sniffer::kAbiVersion;
    } catch (...) {
        return diting::sniffer::kAbiVersion;
    }
}

DITING_EXPORT uint32_t diting_sniffer_classify(const uint8_t* data, size_t length, uint8_t** out,
                                               size_t* out_len) noexcept {
    try {
        if (length != 0 && data == nullptr) {
            return diting::sniffer::kStatusBadArgument;
        }
        const std::span<const uint8_t> input = length == 0 ? std::span<const uint8_t>{}
                                                           : std::span<const uint8_t>{data, length};
        const auto sniffed = diting::sniffer::classify(input);
        const auto payload = diting::sniffer::encode_payload(static_cast<uint8_t>(sniffed.kind),
                                                             sniffed.host);
        if (out == nullptr || out_len == nullptr) {
            return diting::sniffer::kStatusBadArgument;
        }
        const std::string bytes(reinterpret_cast<const char*>(payload.data()), payload.size());
        uint8_t* pointer = diting::ffi::respond(std::optional<std::string>(bytes), out_len);
        if (pointer == nullptr) {
            return diting::sniffer::kStatusBadArgument;
        }
        *out = pointer;
        return diting::sniffer::kStatusOk;
    } catch (...) {
        return diting::sniffer::kStatusBadArgument;
    }
}

DITING_EXPORT void diting_sniffer_free_bytes(uint8_t* pointer, size_t length) noexcept {
    try {
        diting::ffi::free_bytes(pointer, length);
    } catch (...) {
    }
}

}  // extern "C"
