#include "kernels/request/go_compat.hpp"

#include <algorithm>
#include <string>
#include <string_view>

#include "common/unicode.hpp"

namespace diting::request::go_compat {

std::string go_lower(std::string_view text) {
    const bool ascii =
        std::all_of(text.begin(), text.end(), [](char ch) {
            return static_cast<unsigned char>(ch) < 0x80;
        });
    std::string out;
    out.reserve(text.size());
    if (ascii) {
        for (const char ch : text) {
            if (ch >= 'A' && ch <= 'Z') {
                out.push_back(static_cast<char>(ch - 'A' + 'a'));
            } else {
                out.push_back(ch);
            }
        }
        return out;
    }
    size_t pos = 0;
    while (pos < text.size()) {
        const size_t before = pos;
        char32_t cp = 0;
        if (!unicode::decode_next(text, pos, cp)) {
            out.append(text.substr(before));
            break;
        }
        if (cp == 0x0130) {
            out.push_back('i');
            continue;
        }
        const std::string mapped = unicode::to_lower_char(cp);
        if (mapped.empty()) {
            unicode::append_utf8(out, cp);
            continue;
        }
        size_t mapped_pos = 0;
        char32_t first = 0;
        if (unicode::decode_next(mapped, mapped_pos, first)) {
            unicode::append_utf8(out, first);
        } else {
            unicode::append_utf8(out, cp);
        }
    }
    return out;
}

std::string_view go_trim_space(std::string_view text) noexcept {
    return unicode::trim(text);
}

std::string normalize_domain(std::string_view domain) {
    bool canonical = true;
    for (const char raw : domain) {
        const auto byte = static_cast<unsigned char>(raw);
        if ((byte >= 'A' && byte <= 'Z') || byte >= 0x80 || byte <= ' ') {
            canonical = false;
            break;
        }
    }
    std::string lowered = canonical ? std::string(domain)
                                    : go_lower(unicode::trim(domain));
    if (!lowered.empty() && lowered.back() == '.') {
        lowered.pop_back();
    }
    return lowered;
}

std::optional<std::pair<std::string_view, std::string_view>> split_host_port_ref(
    std::string_view hostport) noexcept {
    const size_t index = hostport.rfind(':');
    if (index == std::string_view::npos) {
        return std::nullopt;
    }
    size_t host_start = 0;
    size_t host_end = 0;
    if (!hostport.empty() && hostport[0] == '[') {
        const size_t end = hostport.find(']');
        if (end == std::string_view::npos) {
            return std::nullopt;
        }
        if (end + 1 == hostport.size() || end + 1 != index) {
            return std::nullopt;
        }
        host_start = 1;
        host_end = end;
    } else {
        if (hostport.substr(0, index).find(':') != std::string_view::npos) {
            return std::nullopt;
        }
        host_start = 0;
        host_end = index;
    }
    const size_t bracket_from = host_start == 1 ? 1 : 0;
    const size_t close_from = host_start == 1 ? host_end + 1 : 0;
    if (hostport.substr(bracket_from).find('[') != std::string_view::npos) {
        return std::nullopt;
    }
    if (hostport.substr(close_from).find(']') != std::string_view::npos) {
        return std::nullopt;
    }
    return std::make_pair(hostport.substr(host_start, host_end - host_start),
                          hostport.substr(index + 1));
}

std::string join_host_port_text(std::string_view host, std::string_view port) {
    std::string out;
    if (host.find(':') != std::string_view::npos) {
        out.reserve(host.size() + port.size() + 3);
        out.push_back('[');
        out.append(host);
        out.append("]:");
        out.append(port);
    } else {
        out.reserve(host.size() + port.size() + 1);
        out.append(host);
        out.push_back(':');
        out.append(port);
    }
    return out;
}

}  // namespace diting::request::go_compat
