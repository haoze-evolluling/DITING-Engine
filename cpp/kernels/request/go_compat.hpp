#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace diting::request::go_compat {

std::string go_lower(std::string_view text);
std::string_view go_trim_space(std::string_view text) noexcept;
std::string normalize_domain(std::string_view domain);
std::optional<std::pair<std::string_view, std::string_view>> split_host_port_ref(
    std::string_view hostport) noexcept;
std::string join_host_port_text(std::string_view host, std::string_view port);

}  // namespace diting::request::go_compat
