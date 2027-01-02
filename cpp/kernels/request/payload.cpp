#include "kernels/request/request.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "common/unicode.hpp"

namespace diting::request {
namespace {

class Reader {
public:
    explicit Reader(std::span<const uint8_t> data) : data_(data) {}

    bool at_end() const noexcept { return position_ == data_.size(); }

    std::optional<std::span<const uint8_t>> take(size_t length) {
        if (length > data_.size() - position_) {
            return std::nullopt;
        }
        const auto slice = data_.subspan(position_, length);
        position_ += length;
        return slice;
    }

    std::optional<uint32_t> u32() {
        const auto bytes = take(4);
        if (!bytes.has_value()) {
            return std::nullopt;
        }
        return static_cast<uint32_t>((*bytes)[0]) |
               (static_cast<uint32_t>((*bytes)[1]) << 8) |
               (static_cast<uint32_t>((*bytes)[2]) << 16) |
               (static_cast<uint32_t>((*bytes)[3]) << 24);
    }

    std::optional<int64_t> i64() {
        const auto bytes = take(8);
        if (!bytes.has_value()) {
            return std::nullopt;
        }
        uint64_t value = 0;
        for (int index = 7; index >= 0; --index) {
            value = (value << 8) | (*bytes)[static_cast<size_t>(index)];
        }
        return static_cast<int64_t>(value);
    }

    std::optional<size_t> count(size_t stride) {
        const auto raw = i64();
        if (!raw.has_value() || *raw < 0) {
            return std::nullopt;
        }
        const auto count = static_cast<uint64_t>(*raw);
        if (count > data_.size()) {
            return std::nullopt;
        }
        const size_t remaining = data_.size() - position_;
        if (stride != 0 && count > remaining / stride) {
            return std::nullopt;
        }
        return static_cast<size_t>(count);
    }

    std::optional<std::string> text_u32() {
        const auto length = u32();
        if (!length.has_value()) {
            return std::nullopt;
        }
        const auto bytes = take(*length);
        if (!bytes.has_value()) {
            return std::nullopt;
        }
        const std::string_view text(reinterpret_cast<const char*>(bytes->data()),
                                    bytes->size());
        if (!unicode::is_valid_utf8(text)) {
            return std::nullopt;
        }
        return std::string(text);
    }

private:
    std::span<const uint8_t> data_;
    size_t position_ = 0;
};

void put_i64(std::vector<uint8_t>& out, int64_t value) {
    const auto raw = static_cast<uint64_t>(value);
    for (int index = 0; index < 8; ++index) {
        out.push_back(static_cast<uint8_t>((raw >> (index * 8)) & 0xFF));
    }
}

void put_text_u32(std::vector<uint8_t>& out, std::string_view text) {
    const auto length = static_cast<uint32_t>(text.size());
    out.push_back(static_cast<uint8_t>(length & 0xFF));
    out.push_back(static_cast<uint8_t>((length >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((length >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((length >> 24) & 0xFF));
    out.insert(out.end(), text.begin(), text.end());
}

}  // namespace

std::optional<std::vector<std::pair<std::string, std::string>>> decode_rules(
    std::span<const uint8_t> payload) {
    Reader reader(payload);
    const auto count = reader.count(8);
    if (!count.has_value()) {
        return std::nullopt;
    }
    std::vector<std::pair<std::string, std::string>> rules;
    rules.reserve(*count);
    for (size_t index = 0; index < *count; ++index) {
        auto kind = reader.text_u32();
        auto pattern = reader.text_u32();
        if (!kind.has_value() || !pattern.has_value()) {
            return std::nullopt;
        }
        rules.emplace_back(std::move(*kind), std::move(*pattern));
    }
    if (!reader.at_end()) {
        return std::nullopt;
    }
    return rules;
}

std::vector<Rule> build_rules(
    const std::vector<std::pair<std::string, std::string>>& rules) {
    return normalize_all(rules);
}

std::optional<MatchRequest> decode_match(std::span<const uint8_t> payload) {
    Reader reader(payload);
    auto scheme = reader.text_u32();
    auto host = reader.text_u32();
    auto path = reader.text_u32();
    if (!scheme.has_value() || !host.has_value() || !path.has_value() ||
        !reader.at_end()) {
        return std::nullopt;
    }
    return MatchRequest{std::move(*scheme), std::move(*host), std::move(*path)};
}

std::vector<uint8_t> encode_match(std::span<const Rule> rules,
                                  const MatchRequest& request) {
    const Decision decision = decide(rules, request.scheme, request.host, request.path);
    std::vector<uint8_t> body;
    body.reserve(decision.pattern.size() + decision.domain_host.size() + 24);
    put_i64(body, decision.matched ? 1 : 0);
    put_i64(body, decision.blocked ? 1 : 0);
    put_text_u32(body, decision.pattern);
    put_text_u32(body, decision.domain_host);
    return body;
}

}  // namespace diting::request
