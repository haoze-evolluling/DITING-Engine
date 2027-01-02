#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace diting::name {

inline constexpr std::string_view kEchPublicNames[] = {"cloudflare-ech.com"};

bool valid_parsed_name(std::string_view name) noexcept;
uint8_t dns_label_class(uint8_t byte) noexcept;

std::optional<std::string> to_punycode_name(std::span<const uint8_t> value);
std::optional<std::string> clean_validated_name(std::span<const uint8_t> value);
std::optional<std::string> clean_server_name(std::span<const uint8_t> value);

std::optional<std::string> to_punycode_name(std::string_view value);
std::optional<std::string> clean_validated_name(std::string_view value);
std::optional<std::string> clean_server_name(std::string_view value);

bool is_ech_public_name(std::string_view name) noexcept;

}  // namespace diting::name
