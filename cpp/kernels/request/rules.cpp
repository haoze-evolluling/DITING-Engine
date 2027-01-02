#include "kernels/request/request.hpp"

#include <algorithm>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/unicode.hpp"
#include "kernels/request/go_compat.hpp"

namespace diting::request {
namespace {

std::string strip_trailing_dot(std::string_view host) {
    if (!host.empty() && host.back() == '.') {
        return std::string(host.substr(0, host.size() - 1));
    }
    return std::string(host);
}

std::string normalize_authority_pattern(std::string_view authority) {
    if (!authority.empty() && authority.front() == '[') {
        return std::string(authority);
    }
    const size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
        const std::string_view host = authority.substr(0, colon);
        const std::string_view port = authority.substr(colon + 1);
        if (host.find(':') == std::string_view::npos && !port.empty() &&
            std::all_of(port.begin(), port.end(),
                        [](char ch) { return ch >= '0' && ch <= '9'; })) {
            const std::string stripped = strip_trailing_dot(host);
            if (stripped.size() != host.size()) {
                return stripped + ":" + std::string(port);
            }
        }
        return std::string(authority);
    }
    return strip_trailing_dot(authority);
}

std::string normalize_url_pattern(std::string_view pattern) {
    const size_t sep = pattern.find("://");
    if (sep == std::string_view::npos) {
        return std::string(pattern);
    }
    const std::string_view scheme = pattern.substr(0, sep);
    const std::string_view rest = pattern.substr(sep + 3);
    const size_t slash = rest.find('/');
    const std::string_view authority =
        slash == std::string_view::npos ? rest : rest.substr(0, slash);
    const std::string_view suffix = slash == std::string_view::npos ? std::string_view() : rest.substr(slash);
    return std::string(scheme) + "://" + normalize_authority_pattern(authority) +
           std::string(suffix);
}

std::string normalize_host_path_pattern(std::string_view pattern) {
    const size_t slash = pattern.find('/');
    if (slash == std::string_view::npos) {
        return normalize_authority_pattern(pattern);
    }
    return normalize_authority_pattern(pattern.substr(0, slash)) + "/" +
           std::string(pattern.substr(slash + 1));
}

}  // namespace

bool Rule::matches(std::string_view url, std::string_view host_path,
                   std::string_view path) const {
    std::string_view haystack = host_path;
    if (scope == MatchScope::Url) {
        haystack = url;
    } else if (scope == MatchScope::Path) {
        haystack = path;
    }
    return pattern_matches(pattern, haystack);
}

std::optional<Rule> normalize(std::string_view kind, std::string_view pattern) {
    bool allow = false;
    if (kind == "block") {
        allow = false;
    } else if (kind == "allow") {
        allow = true;
    } else {
        return std::nullopt;
    }
    std::string lowered = go_compat::go_lower(unicode::trim(pattern));
    if (lowered.find("://") != std::string::npos &&
        !lowered.starts_with("http://") && !lowered.starts_with("https://")) {
        return std::nullopt;
    }
    MatchScope scope = MatchScope::HostPath;
    std::string normalized;
    if (lowered.starts_with("http://") || lowered.starts_with("https://")) {
        scope = MatchScope::Url;
        normalized = normalize_url_pattern(lowered);
    } else if (!lowered.empty() && lowered.front() == '/') {
        scope = MatchScope::Path;
        normalized = lowered;
    } else {
        scope = MatchScope::HostPath;
        normalized = normalize_host_path_pattern(lowered);
    }
    if (normalized.empty()) {
        return std::nullopt;
    }
    return Rule{allow, std::move(normalized), scope};
}

std::vector<Rule> normalize_all(
    const std::vector<std::pair<std::string, std::string>>& rules) {
    std::vector<Rule> out;
    out.reserve(rules.size());
    for (const auto& [kind, pattern] : rules) {
        auto rule = normalize(kind, pattern);
        if (rule.has_value()) {
            out.push_back(std::move(*rule));
        }
    }
    return out;
}

bool pattern_matches(std::string_view pattern, std::string_view haystack) noexcept {
    if (pattern.find('*') == std::string_view::npos) {
        return haystack.starts_with(pattern);
    }
    std::string_view rest = haystack;
    size_t start = 0;
    bool first = true;
    while (true) {
        const size_t star = pattern.find('*', start);
        const std::string_view segment =
            star == std::string_view::npos ? pattern.substr(start)
                                           : pattern.substr(start, star - start);
        if (first) {
            first = false;
            if (!rest.starts_with(segment)) {
                return false;
            }
            rest.remove_prefix(segment.size());
        } else if (!segment.empty()) {
            const size_t index = rest.find(segment);
            if (index == std::string_view::npos) {
                return false;
            }
            rest.remove_prefix(index + segment.size());
        }
        if (star == std::string_view::npos) {
            break;
        }
        start = star + 1;
    }
    return true;
}

}  // namespace diting::request
