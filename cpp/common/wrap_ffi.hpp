#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace diting::ffi::wrap {

uint32_t finish(std::optional<std::vector<uint8_t>> bytes, uint8_t** out,
                size_t* out_len) noexcept;

}  // namespace diting::ffi::wrap

extern "C" {

void diting_cpp_free_bytes(uint8_t* pointer, size_t length) noexcept;

}
