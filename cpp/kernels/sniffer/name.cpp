#include "kernels/sniffer/internal.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "common/unicode.hpp"
#include "kernels/name/name.hpp"
#include "kernels/sniffer/sniffer.hpp"

namespace diting::sniffer {

std::vector<std::string> Candidates::all() const {
    std::vector<std::string> result;
    result.reserve(first_.empty() ? extra_.size() : extra_.size() + 1);
    if (!first_.empty()) {
        result.push_back(first_);
    }
    result.insert(result.end(), extra_.begin(), extra_.end());
    return result;
}

void Candidates::add(std::string_view name) {
    if (name.empty() || name == first_) {
        return;
    }
    if (first_.empty()) {
        first_ = std::string(name);
        return;
    }
    for (const auto& existing : extra_) {
        if (existing == name) {
            return;
        }
    }
    if (extra_.size() >= 7) {
        return;
    }
    extra_.emplace_back(name);
}

void Candidates::add_all(const Candidates& other) {
    for (const auto& name : other.all()) {
        add(name);
    }
}

namespace detail {
namespace {

bool is_ascii_space_trim(uint8_t byte) noexcept {
    return byte == ' ' || byte == '\t' || byte == '\n' || byte == '\x0b' || byte == '\x0c' ||
           byte == '\r';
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

uint8_t ascii_lower(uint8_t byte) noexcept {
    if (byte >= 'A' && byte <= 'Z') {
        return static_cast<uint8_t>(byte + 32);
    }
    return byte;
}

}  // namespace

std::span<const uint8_t> trim_space(std::span<const uint8_t> value) noexcept {
    size_t begin = 0;
    while (begin < value.size()) {
        const uint8_t byte = value[begin];
        if (is_ascii_space_trim(byte)) {
            begin += 1;
            continue;
        }
        if (byte == 0xc2 && value.size() - begin >= 2 &&
            (value[begin + 1] == 0x85 || value[begin + 1] == 0xa0)) {
            begin += 2;
            continue;
        }
        break;
    }
    size_t end = value.size();
    while (end > begin) {
        const uint8_t byte = value[end - 1];
        if (is_ascii_space_trim(byte)) {
            end -= 1;
            continue;
        }
        if ((byte == 0x85 || byte == 0xa0) && end - begin >= 2 && value[end - 2] == 0xc2) {
            end -= 2;
            continue;
        }
        break;
    }
    return value.subspan(begin, end - begin);
}

bool equal_fold_bytes(std::span<const uint8_t> bytes, std::string_view text) {
    if (bytes.size() == text.size()) {
        bool ascii_equal = true;
        for (size_t index = 0; index < bytes.size(); ++index) {
            if (ascii_lower(bytes[index]) != ascii_lower(static_cast<uint8_t>(text[index]))) {
                ascii_equal = false;
                break;
            }
        }
        if (ascii_equal) {
            return true;
        }
    }
    const std::string_view folded(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (!unicode::is_valid_utf8(folded)) {
        return false;
    }
    size_t left_pos = 0;
    size_t right_pos = 0;
    while (true) {
        char32_t left = 0;
        char32_t right = 0;
        const bool has_left = unicode::decode_next(folded, left_pos, left);
        const bool has_right = unicode::decode_next(text, right_pos, right);
        if (!has_left && !has_right) {
            return true;
        }
        if (!has_left || !has_right || fold_char(left) != right) {
            return false;
        }
    }
}

std::optional<std::string> clean_http_host(std::span<const uint8_t> value0) {
    auto value = trim_space(value0);
    if (value.size() >= 2 && value[0] == '*' && value[1] == '.') {
        value = value.subspan(2);
    }
    for (size_t index = value.size(); index > 0; --index) {
        if (value[index - 1] == '@') {
            value = value.subspan(index);
            break;
        }
    }
    bool has_bracket = false;
    for (uint8_t byte : value) {
        if (byte == ']') {
            has_bracket = true;
            break;
        }
    }
    for (size_t index = value.size(); index > 0; --index) {
        if (value[index - 1] == ':') {
            if (index - 1 > 0 && !has_bracket) {
                value = value.first(index - 1);
            }
            break;
        }
    }
    while (!value.empty() && (value.front() == '[' || value.front() == ']')) {
        value = value.subspan(1);
    }
    while (!value.empty() && (value.back() == '[' || value.back() == ']')) {
        value = value.first(value.size() - 1);
    }
    while (!value.empty() && value.back() == '.') {
        value = value.first(value.size() - 1);
    }
    return name::clean_validated_name(value);
}

}  // namespace detail

}  // namespace diting::sniffer
