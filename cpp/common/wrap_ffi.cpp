#include "common/wrap_ffi.hpp"

#include <string>

#include "common/ffi_abi.hpp"

namespace diting::ffi::wrap {

uint32_t finish(std::optional<std::vector<uint8_t>> bytes, uint8_t** out,
                size_t* out_len) noexcept {
    if (out == nullptr || out_len == nullptr) {
        return 1;
    }
    *out = nullptr;
    *out_len = 0;
    if (!bytes.has_value()) {
        return 2;
    }
    const std::string body(reinterpret_cast<const char*>(bytes->data()), bytes->size());
    *out = diting::ffi::respond(std::optional<std::string>(body), out_len);
    return 0;
}

}  // namespace diting::ffi::wrap

extern "C" {

void diting_cpp_free_bytes(uint8_t* pointer, size_t length) noexcept {
    diting::ffi::free_bytes(pointer, length);
}

}
