#include "kernels/sniffer/internal.hpp"
#include "kernels/sniffer/sniffer.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/unicode.hpp"

namespace diting::sniffer {
namespace {

constexpr std::string_view kHttpMethods[] = {
    "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
    "REPORT",   "SEARCH",    "QUERY", "NOTIFY", "SUBSCRIBE", "POLL",
};

bool is_token_char(uint8_t byte) noexcept {
    if ((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
        (byte >= '0' && byte <= '9')) {
        return true;
    }
    switch (byte) {
        case '!':
        case '#':
        case '$':
        case '%':
        case '&':
        case '\'':
        case '*':
        case '+':
        case '-':
        case '.':
        case '^':
        case '_':
        case '`':
        case '|':
        case '~':
            return true;
        default:
            return false;
    }
}

bool valid_method_token(std::span<const uint8_t> method) noexcept {
    if (method.empty() || method.size() > 64) {
        return false;
    }
    for (uint8_t byte : method) {
        if (!is_token_char(byte)) {
            return false;
        }
    }
    return true;
}

bool known_method(std::span<const uint8_t> method) {
    for (std::string_view known :
         {"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"}) {
        if (detail::equal_fold_bytes(method, known)) {
            return true;
        }
    }
    for (std::string_view known : kHttpMethods) {
        if (detail::equal_fold_bytes(method, known)) {
            return true;
        }
    }
    return false;
}

bool is_ascii_digit(uint8_t byte) noexcept {
    return byte >= '0' && byte <= '9';
}

bool valid_http_version(std::span<const uint8_t> version) noexcept {
    constexpr std::string_view prefix = "HTTP/";
    if (version.size() < prefix.size() ||
        std::string_view(reinterpret_cast<const char*>(version.data()), prefix.size()) != prefix) {
        return false;
    }
    const auto rest = version.subspan(prefix.size());
    size_t first_dot = rest.size();
    for (size_t index = 0; index < rest.size(); ++index) {
        if (rest[index] == '.') {
            first_dot = index;
            break;
        }
    }
    const auto major = rest.first(first_dot);
    if (major.empty()) {
        return false;
    }
    for (uint8_t byte : major) {
        if (!is_ascii_digit(byte)) {
            return false;
        }
    }
    if (first_dot == rest.size()) {
        return true;
    }
    const auto tail = rest.subspan(first_dot + 1);
    size_t second_dot = tail.size();
    for (size_t index = 0; index < tail.size(); ++index) {
        if (tail[index] == '.') {
            second_dot = index;
            break;
        }
    }
    if (second_dot != tail.size()) {
        return false;
    }
    if (tail.empty()) {
        return false;
    }
    for (uint8_t byte : tail) {
        if (!is_ascii_digit(byte)) {
            return false;
        }
    }
    return true;
}

bool http_version_prefix(std::span<const uint8_t> version) noexcept {
    constexpr std::string_view prefix = "HTTP/";
    if (version.size() <= prefix.size()) {
        const std::string_view text(reinterpret_cast<const char*>(version.data()), version.size());
        return prefix.starts_with(text);
    }
    if (std::string_view(reinterpret_cast<const char*>(version.data()), prefix.size()) != prefix) {
        return false;
    }
    for (uint8_t byte : version.subspan(prefix.size())) {
        if (!is_ascii_digit(byte) && byte != '.') {
            return false;
        }
    }
    return true;
}

bool h2c_preface_prefix(std::span<const uint8_t> bytes) noexcept {
    if (bytes.empty() || bytes.size() >= kH2cPreface.size()) {
        return false;
    }
    const std::string_view text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    return kH2cPreface.starts_with(text);
}

bool is_token_char_cstr(char c) noexcept {
    return is_token_char(static_cast<uint8_t>(c));
}

bool looks_http_prefix_impl(std::span<const uint8_t> bytes) {
    if (bytes.empty() || bytes.size() > 8192) {
        return false;
    }
    if (is_h2c_preface(bytes) || h2c_preface_prefix(bytes)) {
        return true;
    }
    for (size_t index = 0; index < bytes.size(); ++index) {
        const uint8_t byte = bytes[index];
        if (byte == ' ' || byte == '\t') {
            return valid_method_token(bytes.first(index));
        }
        if (!is_token_char(byte)) {
            return false;
        }
        if (index >= 64) {
            return false;
        }
    }
    return true;
}

HttpHostState state_of(const Candidates& candidates) noexcept {
    return candidates.is_empty() ? HttpHostState::None : HttpHostState::Found;
}

std::span<const uint8_t> version_token(std::span<const uint8_t> rest) {
    auto version = rest;
    while (!version.empty() && (version[0] == ' ' || version[0] == '\t')) {
        version = version.subspan(1);
    }
    for (size_t index = 0; index < version.size(); ++index) {
        if (version[index] == '\n') {
            version = version.first(index);
            break;
        }
    }
    if (!version.empty() && version.back() == '\r') {
        version = version.first(version.size() - 1);
    }
    for (size_t index = 0; index < version.size(); ++index) {
        if (version[index] == ' ' || version[index] == '\t') {
            return version.first(index);
        }
    }
    return version;
}

bool valid_scheme(std::span<const uint8_t> scheme) noexcept {
    if (scheme.empty()) {
        return false;
    }
    const uint8_t first = scheme[0];
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z'))) {
        return false;
    }
    for (uint8_t byte : scheme.subspan(1)) {
        const bool alpha = (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z');
        if (!alpha && !is_ascii_digit(byte) && byte != '+' && byte != '-' && byte != '.') {
            return false;
        }
    }
    return true;
}

std::pair<char32_t, size_t> decode_rune(std::span<const uint8_t> bytes) noexcept {
    const std::string_view text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    size_t pos = 0;
    char32_t cp = 0;
    if (!unicode::decode_next(text, pos, cp)) {
        return {0xFFFD, 1};
    }
    return {cp, pos};
}

std::pair<char32_t, size_t> decode_last_rune(std::span<const uint8_t> bytes) noexcept {
    const size_t start = bytes.size() > 4 ? bytes.size() - 4 : 0;
    for (size_t index = start; index < bytes.size(); ++index) {
        auto [rune, size] = decode_rune(bytes.subspan(index));
        if (size == bytes.size() - index) {
            return {rune, size};
        }
    }
    return {0xFFFD, 1};
}

char32_t fold_char(char32_t cp) noexcept {
    if (cp >= 'A' && cp <= 'Z') {
        return cp + 32;
    }
    if (cp == 0x017F) {
        return 's';
    }
    return cp;
}

std::optional<std::span<const uint8_t>> host_header_value(std::span<const uint8_t> line) {
    constexpr char32_t target[4] = {'h', 'o', 's', 't'};
    size_t at = 0;
    for (char32_t expected : target) {
        if (at >= line.size()) {
            return std::nullopt;
        }
        auto [rune, size] = decode_rune(line.subspan(at));
        if (fold_char(rune) != expected) {
            return std::nullopt;
        }
        at += size;
    }
    auto rest = line.subspan(at);
    while (!rest.empty() && (rest[0] == ' ' || rest[0] == '\t')) {
        rest = rest.subspan(1);
    }
    if (rest.empty() || rest[0] != ':') {
        return std::nullopt;
    }
    return rest.subspan(1);
}

std::optional<std::span<const uint8_t>> header_value(std::span<const uint8_t> line,
                                                     std::string_view name) {
    if (line.size() <= name.size() || !detail::equal_fold_bytes(line.first(name.size()), name)) {
        return std::nullopt;
    }
    auto rest = line.subspan(name.size());
    while (!rest.empty() && (rest[0] == ' ' || rest[0] == '\t')) {
        rest = rest.subspan(1);
    }
    if (rest.empty() || rest[0] != ':') {
        return std::nullopt;
    }
    return detail::trim_space(rest.subspan(1));
}

int64_t atoi_bytes(std::span<const uint8_t> value) noexcept {
    if (value.empty()) {
        return -1;
    }
    int64_t number = 0;
    for (uint8_t byte : value) {
        if (!is_ascii_digit(byte)) {
            return -1;
        }
        number = number * 10 + static_cast<int64_t>(byte - '0');
        if (number > (int64_t{1} << 30)) {
            return -1;
        }
    }
    return number;
}

std::optional<size_t> find_subslice(std::span<const uint8_t> haystack,
                                    std::string_view needle) {
    if (needle.empty() || haystack.size() < needle.size()) {
        return std::nullopt;
    }
    for (size_t index = 0; index + needle.size() <= haystack.size(); ++index) {
        bool match = true;
        for (size_t offset = 0; offset < needle.size(); ++offset) {
            if (haystack[index + offset] != static_cast<uint8_t>(needle[offset])) {
                match = false;
                break;
            }
        }
        if (match) {
            return index;
        }
    }
    return std::nullopt;
}

bool contains_fold(std::span<const uint8_t> haystack, std::string_view needle_lower) {
    if (haystack.size() < needle_lower.size()) {
        return false;
    }
    for (size_t index = 0; index + needle_lower.size() <= haystack.size(); ++index) {
        bool match = true;
        for (size_t offset = 0; offset < needle_lower.size(); ++offset) {
            uint8_t left = haystack[index + offset];
            if (left >= 'A' && left <= 'Z') {
                left = static_cast<uint8_t>(left + 32);
            }
            if (left != static_cast<uint8_t>(needle_lower[offset])) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

bool equal_fold_host(std::span<const uint8_t> name) {
    constexpr char32_t target[4] = {'h', 'o', 's', 't'};
    size_t position = 0;
    size_t index = 0;
    while (position < name.size()) {
        auto [rune, size] = decode_rune(name.subspan(position));
        if (index >= 4 || fold_char(rune) != target[index]) {
            return false;
        }
        position += size;
        index += 1;
    }
    return index == 4;
}

}  // namespace

bool is_h2c_preface(std::span<const uint8_t> bytes) noexcept {
    if (bytes.size() < kH2cPreface.size()) {
        return false;
    }
    return std::string_view(reinterpret_cast<const char*>(bytes.data()), kH2cPreface.size()) ==
           kH2cPreface;
}

bool looks_http_prefix(std::span<const uint8_t> bytes) noexcept {
    try {
        return looks_http_prefix_impl(bytes);
    } catch (...) {
        return false;
    }
}

std::pair<Candidates, HttpHostState> parse_http_hosts_state(std::span<const uint8_t> input) {
    constexpr size_t kMaxRequests = 4;
    const bool truncated = input.size() > kMaxHttpHead;
    auto bytes = truncated ? input.first(kMaxHttpHead) : input;
    Candidates candidates;
    for (size_t request_index = 0; request_index < kMaxRequests; ++request_index) {
        if (is_h2c_preface(bytes) || (request_index == 0 && h2c_preface_prefix(bytes))) {
            if (is_h2c_preface(bytes)) {
                candidates.add(kH2cPrefaceMarker);
            }
            return {candidates, HttpHostState::NeedMore};
        }
        std::optional<size_t> separator;
        for (size_t index = 0; index < bytes.size() && index < 65; ++index) {
            const uint8_t byte = bytes[index];
            if (byte == ' ' || byte == '\t') {
                separator = index;
                break;
            }
            if (byte == '\n') {
                break;
            }
        }
        if (!separator.has_value() || *separator == 0) {
            if (request_index == 0 && !truncated && looks_http_prefix_impl(bytes)) {
                return {Candidates{}, HttpHostState::NeedMore};
            }
            break;
        }
        const auto method = bytes.first(*separator);
        if (!valid_method_token(method)) {
            break;
        }
        const bool known = known_method(method);
        auto rest = bytes.subspan(*separator);
        while (!rest.empty() && (rest[0] == ' ' || rest[0] == '\t')) {
            rest = rest.subspan(1);
        }
        std::optional<size_t> line_end;
        for (size_t index = 0; index < rest.size(); ++index) {
            if (rest[index] == '\n') {
                line_end = index;
                break;
            }
        }
        std::optional<size_t> target_end;
        for (size_t index = 0; index < rest.size(); ++index) {
            const uint8_t byte = rest[index];
            if (byte == ' ' || byte == '\t' || byte == '\n') {
                if (byte != '\n') {
                    target_end = index;
                }
                break;
            }
        }
        std::span<const uint8_t> target;
        if (target_end.has_value() && (!line_end.has_value() || *target_end < *line_end)) {
            const size_t end = *target_end;
            if (!known) {
                const auto version = version_token(rest.subspan(end));
                if (!valid_http_version(version)) {
                    if (request_index == 0 && !truncated && !line_end.has_value() &&
                        http_version_prefix(version)) {
                        return {Candidates{}, HttpHostState::NeedMore};
                    }
                    return {candidates, state_of(candidates)};
                }
            }
            if (request_index > 0) {
                const auto version = version_token(rest.subspan(end));
                constexpr std::string_view prefix = "HTTP/";
                const bool has_prefix =
                    version.size() >= prefix.size() &&
                    std::string_view(reinterpret_cast<const char*>(version.data()), prefix.size()) ==
                        prefix;
                if (!has_prefix) {
                    return {candidates, state_of(candidates)};
                }
            }
            target = rest.first(end);
        } else if (line_end.has_value() && request_index == 0 && known) {
            target = rest.first(*line_end);
            if (!target.empty() && target.back() == '\r') {
                target = target.first(target.size() - 1);
            }
        } else if (line_end.has_value() && !known) {
            return {candidates, state_of(candidates)};
        } else {
            if (request_index == 0 && !truncated) {
                return {Candidates{}, HttpHostState::NeedMore};
            }
            return {candidates, state_of(candidates)};
        }
        if (!line_end.has_value()) {
            if (request_index == 0 && !truncated) {
                return {Candidates{}, HttpHostState::NeedMore};
            }
            return {candidates, state_of(candidates)};
        }
        if (detail::equal_fold_bytes(method, "CONNECT")) {
            if (auto host = detail::clean_http_host(target); host.has_value()) {
                candidates.add(*host);
            }
        } else if (!target.empty() && target[0] != '/') {
            if (auto scheme_end = find_subslice(target, "://");
                scheme_end.has_value() && *scheme_end > 0 && *scheme_end <= 16 &&
                valid_scheme(target.first(*scheme_end))) {
                auto authority = target.subspan(*scheme_end + 3);
                for (size_t index = 0; index < authority.size(); ++index) {
                    const uint8_t byte = authority[index];
                    if (byte == '/' || byte == '?' || byte == '#') {
                        authority = authority.first(index);
                        break;
                    }
                }
                for (size_t index = authority.size(); index > 0; --index) {
                    if (authority[index - 1] == '@') {
                        authority = authority.subspan(index);
                        break;
                    }
                }
                if (auto host = detail::clean_http_host(authority); host.has_value()) {
                    candidates.add(*host);
                }
            }
        }
        auto head = rest.subspan(*line_end + 1);
        bool complete = false;
        bool previous_was_host = false;
        int64_t content_length = -1;
        bool chunked = false;
        while (!head.empty()) {
            std::optional<size_t> newline;
            for (size_t index = 0; index < head.size(); ++index) {
                if (head[index] == '\n') {
                    newline = index;
                    break;
                }
            }
            std::span<const uint8_t> line;
            std::span<const uint8_t> next_head;
            if (!newline.has_value()) {
                line = head;
                next_head = head.subspan(head.size());
            } else {
                line = head.first(*newline);
                next_head = head.subspan(*newline + 1);
            }
            head = next_head;
            if (!line.empty() && line.back() == '\r') {
                line = line.first(line.size() - 1);
            }
            if (line.empty()) {
                complete = true;
                break;
            }
            if (line[0] == ' ' || line[0] == '\t') {
                if (previous_was_host) {
                    if (auto host = detail::clean_http_host(line); host.has_value()) {
                        candidates.add(*host);
                    }
                }
            } else if (auto value = host_header_value(line); value.has_value()) {
                previous_was_host = true;
                if (auto host = detail::clean_http_host(*value); host.has_value()) {
                    candidates.add(*host);
                }
            } else {
                previous_was_host = false;
                if (line[0] == 'c' || line[0] == 'C') {
                    if (auto value = header_value(line, "content-length"); value.has_value()) {
                        content_length = atoi_bytes(*value);
                    }
                } else if (line[0] == 't' || line[0] == 'T') {
                    if (auto value = header_value(line, "transfer-encoding");
                        value.has_value() && contains_fold(*value, "chunked")) {
                        chunked = true;
                    }
                }
            }
            if (!newline.has_value()) {
                break;
            }
        }
        if (!complete) {
            if (request_index == 0 && !truncated) {
                return {candidates, HttpHostState::NeedMore};
            }
            return {candidates, state_of(candidates)};
        }
        if (chunked || head.empty()) {
            break;
        }
        if (content_length > 0) {
            if (static_cast<size_t>(content_length) >= head.size()) {
                break;
            }
            head = head.subspan(static_cast<size_t>(content_length));
        }
        bytes = head;
    }
    return {candidates, state_of(candidates)};
}

Candidates parse_http_hosts(std::span<const uint8_t> bytes) {
    auto [candidates, state] = parse_http_hosts_state(bytes);
    if (state == HttpHostState::Found) {
        return candidates;
    }
    return Candidates{};
}

std::span<const uint8_t> go_trim_space_bytes(std::span<const uint8_t> bytes) noexcept {
    size_t start = 0;
    while (start < bytes.size()) {
        auto [rune, size] = decode_rune(bytes.subspan(start));
        if (!unicode::is_whitespace(rune)) {
            break;
        }
        start += size;
    }
    size_t end = bytes.size();
    while (end > start) {
        auto [rune, size] = decode_last_rune(bytes.subspan(start, end - start));
        if (!unicode::is_whitespace(rune)) {
            break;
        }
        end -= size;
    }
    return bytes.subspan(start, end - start);
}

bool looks_like_http_request(std::span<const uint8_t> bytes) noexcept {
    if (bytes.size() < 7) {
        return false;
    }
    const size_t limit = std::min<size_t>(bytes.size(), 16);
    for (size_t index = 0; index < limit; ++index) {
        if (bytes[index] == ' ') {
            return index + 2 < bytes.size() && bytes[index + 1] == '/';
        }
        const uint8_t byte = bytes[index];
        if (!((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z'))) {
            return false;
        }
    }
    return false;
}

std::span<const uint8_t> parse_http_host(std::span<const uint8_t> bytes) noexcept {
    size_t index = 0;
    while (index < bytes.size()) {
        std::optional<size_t> newline;
        const size_t limit = bytes.size() > 0 ? bytes.size() - 1 : 0;
        for (size_t cursor = index; cursor < limit; ++cursor) {
            if (bytes[cursor] == '\r' && bytes[cursor + 1] == '\n') {
                newline = cursor;
                break;
            }
        }
        if (!newline.has_value()) {
            return {};
        }
        const auto line = bytes.subspan(index, *newline - index);
        index = *newline + 2;
        if (line.empty()) {
            return {};
        }
        std::optional<size_t> colon;
        for (size_t position = 0; position < line.size(); ++position) {
            if (line[position] == ':') {
                colon = position;
                break;
            }
        }
        if (!colon.has_value() || *colon == 0) {
            continue;
        }
        if (!equal_fold_host(line.first(*colon))) {
            continue;
        }
        const auto value = go_trim_space_bytes(line.subspan(*colon + 1));
        for (size_t position = 0; position < value.size(); ++position) {
            if (value[position] == ':') {
                return value.first(position);
            }
        }
        return value;
    }
    return {};
}

}  // namespace diting::sniffer
