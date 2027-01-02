#include "kernels/request/request.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

#include "kernels/request/go_compat.hpp"

namespace diting::request {

Decision decide(std::span<const Rule> rules, std::string_view scheme,
                std::string_view host, std::string_view path) {
    const std::string lowered = go_compat::go_lower(go_compat::go_trim_space(host));
    std::string folded;
    std::string domain_host;
    const auto parsed = go_compat::split_host_port_ref(lowered);
    if (parsed.has_value()) {
        const std::string normalized = go_compat::normalize_domain(parsed->first);
        domain_host = normalized;
        if ((scheme == "http" && parsed->second == "80") ||
            (scheme == "https" && parsed->second == "443")) {
            folded = normalized;
        } else {
            folded = go_compat::join_host_port_text(normalized, parsed->second);
        }
    } else {
        const std::string normalized = go_compat::normalize_domain(lowered);
        domain_host = normalized;
        folded = normalized;
    }

    const std::string_view effective_path =
        path.empty() ? std::string_view("/") : path;
    const std::string path_text(effective_path);
    const std::string url =
        go_compat::go_lower(std::string(scheme) + "://" + folded + path_text);
    const std::string host_path = go_compat::go_lower(folded + path_text);
    const std::string folded_path = go_compat::go_lower(effective_path);

    std::optional<std::size_t> best;
    bool best_allow = false;
    for (std::size_t index = 0; index < rules.size(); ++index) {
        const Rule& rule = rules[index];
        if (!rule.matches(url, host_path, folded_path)) {
            continue;
        }
        const std::size_t length = rule.pattern.size();
        bool better = false;
        if (!best.has_value()) {
            better = true;
        } else {
            const std::size_t best_length = rules[*best].pattern.size();
            better = length > best_length ||
                     (length == best_length && rule.allow && !best_allow);
        }
        if (better) {
            best = index;
            best_allow = rule.allow;
        }
    }

    if (best.has_value()) {
        return Decision{true, !best_allow, rules[*best].pattern, domain_host};
    }
    return Decision{false, false, std::string(), domain_host};
}

}  // namespace diting::request
