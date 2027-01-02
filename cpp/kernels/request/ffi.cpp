#include <cstddef>
#include <cstdint>
#include <new>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "common/export.hpp"
#include "common/ffi_abi.hpp"
#include "kernels/request/request.hpp"

namespace {

constexpr uint32_t kAbiVersion = 1;
constexpr uint32_t kStatusOk = 0;
constexpr uint32_t kStatusBadArgument = 1;
constexpr uint32_t kStatusBadPayload = 2;
constexpr uint32_t kStatusPanic = 3;

struct RuleSet {
    std::vector<diting::request::Rule> rules;
};

std::span<const uint8_t> bytes_or_empty(const uint8_t* pointer, size_t length) noexcept {
    if (pointer == nullptr || length == 0) {
        return {};
    }
    return std::span<const uint8_t>(pointer, length);
}

}  // namespace

extern "C" {

DITING_EXPORT uint32_t diting_request_abi_version() {
    return kAbiVersion;
}

DITING_EXPORT uint32_t diting_request_new(const uint8_t* rules, size_t rules_len,
                                          RuleSet** handle_out) noexcept {
    if (handle_out == nullptr || (rules == nullptr && rules_len != 0)) {
        return kStatusBadArgument;
    }
    *handle_out = nullptr;
    try {
        const auto decoded = diting::request::decode_rules(bytes_or_empty(rules, rules_len));
        if (!decoded.has_value()) {
            return kStatusBadPayload;
        }
        auto* set = new (std::nothrow) RuleSet{diting::request::build_rules(*decoded)};
        if (set == nullptr) {
            return kStatusPanic;
        }
        *handle_out = set;
        return kStatusOk;
    } catch (...) {
        *handle_out = nullptr;
        return kStatusPanic;
    }
}

DITING_EXPORT uint32_t diting_request_match(const RuleSet* handle,
                                            const uint8_t* request,
                                            size_t request_len, uint8_t** out,
                                            size_t* out_len) noexcept {
    if (handle == nullptr || out == nullptr || out_len == nullptr) {
        return kStatusBadArgument;
    }
    if (request == nullptr && request_len != 0) {
        return kStatusBadArgument;
    }
    try {
        const auto decoded = diting::request::decode_match(bytes_or_empty(request, request_len));
        if (!decoded.has_value()) {
            return kStatusBadPayload;
        }
        std::vector<uint8_t> encoded =
            diting::request::encode_match(handle->rules, *decoded);
        std::string payload(reinterpret_cast<const char*>(encoded.data()), encoded.size());
        std::optional<std::string> body(std::move(payload));
        *out = diting::ffi::respond(std::move(body), out_len);
        return kStatusOk;
    } catch (...) {
        return kStatusPanic;
    }
}

DITING_EXPORT void diting_request_close(RuleSet* handle) noexcept {
    if (handle == nullptr) {
        return;
    }
    try {
        delete handle;
    } catch (...) {
    }
}

DITING_EXPORT void diting_request_free_bytes(uint8_t* pointer, size_t length) noexcept {
    diting::ffi::free_bytes(pointer, length);
}

}  // extern "C"
