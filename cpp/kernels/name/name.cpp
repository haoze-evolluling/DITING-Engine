#include "kernels/name/name.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "common/unicode.hpp"

namespace diting::name {
namespace {

constexpr uint32_t kBase = 36;
constexpr uint32_t kTmin = 1;
constexpr uint32_t kTmax = 26;
constexpr uint32_t kSkew = 38;
constexpr uint32_t kDamp = 700;
constexpr uint32_t kInitialBias = 72;
constexpr uint32_t kInitialN = 128;

bool ascii_lower_equal(std::string_view left, std::string_view right) noexcept {
    if (left.size() != right.size()) {
        return false;
    }
    for (size_t index = 0; index < left.size(); ++index) {
        const auto a = static_cast<unsigned char>(left[index]);
        const auto b = static_cast<unsigned char>(right[index]);
        const auto lower_a = (a >= 'A' && a <= 'Z') ? static_cast<unsigned char>(a + 32) : a;
        const auto lower_b = (b >= 'A' && b <= 'Z') ? static_cast<unsigned char>(b + 32) : b;
        if (lower_a != lower_b) {
            return false;
        }
    }
    return true;
}

bool is_control(char32_t cp) noexcept {
    return cp <= 0x1F || (cp >= 0x7F && cp <= 0x9F);
}

bool is_ascii_alnum(uint8_t byte) noexcept {
    return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
           (byte >= '0' && byte <= '9');
}

uint32_t adapt(uint32_t delta, uint32_t num_points, bool first) noexcept {
    delta = first ? delta / kDamp : delta / 2;
    delta += delta / num_points;
    uint32_t k = 0;
    while (delta > ((kBase - kTmin) * kTmax) / 2) {
        delta /= kBase - kTmin;
        k += kBase;
    }
    return k + (((kBase - kTmin + 1) * delta) / (delta + kSkew));
}

char punycode_digit(uint32_t value) noexcept {
    if (value < 26) {
        return static_cast<char>('a' + value);
    }
    return static_cast<char>('0' + (value - 26));
}

std::optional<std::string> punycode_encode_label(std::string_view label) {
    std::vector<char32_t> chars;
    chars.reserve(label.size());
    size_t pos = 0;
    while (pos < label.size()) {
        char32_t cp = 0;
        if (!unicode::decode_next(label, pos, cp)) {
            return std::nullopt;
        }
        chars.push_back(cp);
    }
    std::string out;
    out.reserve(label.size() + 8);
    for (const char32_t cp : chars) {
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        }
    }
    const size_t basic = out.size();
    size_t handled = basic;
    if (basic > 0 && handled < chars.size()) {
        out.push_back('-');
    }
    uint32_t n = kInitialN;
    uint32_t delta = 0;
    uint32_t bias = kInitialBias;
    while (handled < chars.size()) {
        uint32_t m = UINT32_MAX;
        for (const char32_t cp : chars) {
            const auto value = static_cast<uint32_t>(cp);
            if (value >= n && value < m) {
                m = value;
            }
        }
        if (m == UINT32_MAX) {
            return std::nullopt;
        }
        const uint64_t step =
            static_cast<uint64_t>(m - n) * static_cast<uint64_t>(handled + 1);
        if (static_cast<uint64_t>(delta) + step > UINT32_MAX) {
            return std::nullopt;
        }
        delta = static_cast<uint32_t>(delta + step);
        n = m;
        for (const char32_t cp : chars) {
            const auto value = static_cast<uint32_t>(cp);
            if (value < n) {
                if (delta == UINT32_MAX) {
                    return std::nullopt;
                }
                delta += 1;
            } else if (value == n) {
                uint32_t q = delta;
                uint32_t k = kBase;
                for (;;) {
                    const uint32_t t =
                        k <= bias ? kTmin : (k >= bias + kTmax ? kTmax : k - bias);
                    if (q < t) {
                        break;
                    }
                    out.push_back(punycode_digit(t + (q - t) % (kBase - t)));
                    q = (q - t) / (kBase - t);
                    k += kBase;
                }
                out.push_back(punycode_digit(q));
                bias = adapt(delta, static_cast<uint32_t>(handled + 1), handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        if (delta == UINT32_MAX) {
            return std::nullopt;
        }
        delta += 1;
        if (n == UINT32_MAX) {
            return std::nullopt;
        }
        n += 1;
        if (out.size() > 59) {
            return std::nullopt;
        }
    }
    return out;
}

std::optional<std::string> to_punycode_impl(std::string_view text) {
    if (text.empty() || text.size() > 768) {
        return std::nullopt;
    }
    if (!unicode::is_valid_utf8(text)) {
        return std::nullopt;
    }
    std::string mapped;
    mapped.reserve(text.size());
    size_t pos = 0;
    while (pos < text.size()) {
        char32_t cp = 0;
        if (!unicode::decode_next(text, pos, cp)) {
            return std::nullopt;
        }
        if (cp == 0x3002 || cp == 0xFF0E || cp == 0xFF61) {
            mapped.push_back('.');
        } else if (cp >= 0xFF01 && cp <= 0xFF5E) {
            unicode::append_utf8(mapped, cp - 0xFEE0);
        } else if (unicode::is_whitespace(cp) || is_control(cp)) {
            return std::nullopt;
        } else {
            unicode::append_utf8(mapped, cp);
        }
    }
    bool wildcard = false;
    std::string_view body = mapped;
    if (body.size() >= 2 && body[0] == '*' && body[1] == '.') {
        wildcard = true;
        body.remove_prefix(2);
    }
    while (!body.empty() && body.back() == '.') {
        body.remove_suffix(1);
    }
    if (body.empty() || body.front() == '.' || body.find("..") != std::string_view::npos) {
        return std::nullopt;
    }
    std::string out;
    if (wildcard) {
        out.append("*.");
    }
    size_t label_index = 0;
    size_t start = 0;
    while (start <= body.size()) {
        size_t end = body.find('.', start);
        if (end == std::string_view::npos) {
            end = body.size();
        }
        const std::string_view label = body.substr(start, end - start);
        if (label.empty()) {
            return std::nullopt;
        }
        if (label_index > 0) {
            out.push_back('.');
        }
        const bool ascii_label =
            std::all_of(label.begin(), label.end(), [](char ch) {
                return static_cast<unsigned char>(ch) < 0x80;
            });
        if (ascii_label) {
            if (label.size() > 63) {
                return std::nullopt;
            }
            for (const char raw : label) {
                const auto byte = static_cast<unsigned char>(raw);
                if (!is_ascii_alnum(byte) && byte != '-' && byte != '_') {
                    return std::nullopt;
                }
            }
            out.append(unicode::ascii_lower(label));
        } else {
            size_t cursor = 0;
            std::string lower;
            lower.reserve(label.size());
            while (cursor < label.size()) {
                const size_t before = cursor;
                char32_t cp = 0;
                if (!unicode::decode_next(label, cursor, cp)) {
                    return std::nullopt;
                }
                if (cp < 0x80) {
                    const auto byte = static_cast<unsigned char>(label[before]);
                    if (!is_ascii_alnum(byte) && byte != '-' && byte != '_') {
                        return std::nullopt;
                    }
                }
                lower.append(unicode::to_lower_char(cp));
            }
            const auto encoded = punycode_encode_label(lower);
            if (!encoded.has_value() || encoded->size() + 4 > 63) {
                return std::nullopt;
            }
            out.append("xn--");
            out.append(*encoded);
        }
        if (out.size() > 253) {
            return std::nullopt;
        }
        ++label_index;
        if (end == body.size()) {
            break;
        }
        start = end + 1;
    }
    std::string_view checked = out;
    if (wildcard && checked.size() >= 2 && checked[0] == '*' && checked[1] == '.') {
        checked.remove_prefix(2);
    }
    if (!valid_parsed_name(checked)) {
        return std::nullopt;
    }
    return out;
}

std::optional<std::string> clean_validated_impl(std::string_view value) {
    if (value.empty()) {
        return std::nullopt;
    }
    const bool ascii =
        std::all_of(value.begin(), value.end(), [](char ch) {
            return static_cast<unsigned char>(ch) < 0x80;
        });
    if (!ascii) {
        return to_punycode_impl(value);
    }
    if (value.size() > 253) {
        return std::nullopt;
    }
    std::string out;
    out.reserve(value.size());
    bool previous_dot = true;
    for (const char raw : value) {
        const auto byte = static_cast<unsigned char>(raw);
        const auto folded =
            (byte >= 'A' && byte <= 'Z') ? static_cast<unsigned char>(byte + 32) : byte;
        if (!((folded >= 'a' && folded <= 'z') || (folded >= '0' && folded <= '9') ||
              folded == '.' || folded == '-' || folded == '_')) {
            return std::nullopt;
        }
        if (folded == '.' && previous_dot) {
            return std::nullopt;
        }
        previous_dot = folded == '.';
        out.push_back(static_cast<char>(folded));
    }
    if (previous_dot) {
        return std::nullopt;
    }
    return out;
}

std::optional<std::string> clean_server_impl(std::string_view value) {
    if (value.size() >= 2 && value[0] == '*' && value[1] == '.') {
        value.remove_prefix(2);
    }
    const size_t colon = value.rfind(':');
    if (colon != std::string_view::npos && colon > 0 &&
        value.find(']') == std::string_view::npos) {
        const std::string_view suffix = value.substr(colon + 1);
        const bool all_digits =
            !suffix.empty() &&
            std::all_of(suffix.begin(), suffix.end(), [](char ch) {
                return ch >= '0' && ch <= '9';
            });
        if (all_digits) {
            value = value.substr(0, colon);
        }
    }
    while (!value.empty() && value.back() == '.') {
        value.remove_suffix(1);
    }
    return clean_validated_impl(value);
}

}  // namespace

bool valid_parsed_name(std::string_view name) noexcept {
    if (name.empty() || name.size() > 253) {
        return false;
    }
    for (const char raw : name) {
        const auto byte = static_cast<unsigned char>(raw);
        if ((byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9') || byte == '.' ||
            byte == '-' || byte == '_') {
            continue;
        }
        return false;
    }
    return name.front() != '.' && name.back() != '.' &&
           name.find("..") == std::string_view::npos;
}

uint8_t dns_label_class(uint8_t byte) noexcept {
    if ((byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9') || byte == '-' ||
        byte == '_') {
        return 0;
    }
    if (byte >= 'A' && byte <= 'Z') {
        return 1;
    }
    if (byte == '.') {
        return 2;
    }
    if (byte == '*') {
        return 3;
    }
    return 4;
}

std::optional<std::string> to_punycode_name(std::span<const uint8_t> value) {
    return to_punycode_impl(std::string_view(reinterpret_cast<const char*>(value.data()),
                                             value.size()));
}

std::optional<std::string> to_punycode_name(std::string_view value) {
    return to_punycode_impl(value);
}

std::optional<std::string> clean_validated_name(std::span<const uint8_t> value) {
    return clean_validated_impl(std::string_view(reinterpret_cast<const char*>(value.data()),
                                                 value.size()));
}

std::optional<std::string> clean_validated_name(std::string_view value) {
    return clean_validated_impl(value);
}

std::optional<std::string> clean_server_name(std::span<const uint8_t> value) {
    return clean_server_impl(std::string_view(reinterpret_cast<const char*>(value.data()),
                                              value.size()));
}

std::optional<std::string> clean_server_name(std::string_view value) {
    return clean_server_impl(value);
}

bool is_ech_public_name(std::string_view name) noexcept {
    while (!name.empty() && name.back() == '.') {
        name.remove_suffix(1);
    }
    for (const auto public_name : kEchPublicNames) {
        if (ascii_lower_equal(name, public_name)) {
            return true;
        }
        if (name.size() > public_name.size() &&
            name[name.size() - public_name.size() - 1] == '.' &&
            ascii_lower_equal(name.substr(name.size() - public_name.size()), public_name)) {
            return true;
        }
    }
    return false;
}

}  // namespace diting::name
