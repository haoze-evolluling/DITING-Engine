#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "kernels/sniffer/sniffer.hpp"

namespace diting::sniffer::detail {

std::span<const uint8_t> trim_space(std::span<const uint8_t> value) noexcept;
bool equal_fold_bytes(std::span<const uint8_t> bytes, std::string_view text);
std::optional<std::string> clean_http_host(std::span<const uint8_t> value);

}  // namespace diting::sniffer::detail
