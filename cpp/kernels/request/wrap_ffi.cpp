#include "kernels/request/request.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "common/wrap_codec.hpp"
#include "common/wrap_ffi.hpp"

namespace {

using diting::ffi::wrap::Reader;
using diting::ffi::wrap::Writer;
using diting::request::Decision;
using diting::request::MatchRequest;
using diting::request::MatchScope;
using diting::request::Rule;
using diting::request::RuleIndex;

uint8_t scope_code(MatchScope scope) noexcept {
    switch (scope) {
        case MatchScope::Url:
            return 0;
        case MatchScope::HostPath:
            return 1;
        case MatchScope::Path:
            return 2;
    }
    return 1;
}

std::optional<MatchScope> scope_from_code(uint8_t code) {
    switch (code) {
        case 0:
            return MatchScope::Url;
        case 1:
            return MatchScope::HostPath;
        case 2:
            return MatchScope::Path;
        default:
            return std::nullopt;
    }
}

void write_rule(Writer& out, const Rule& rule) {
    out.boolean(rule.allow);
    out.text(rule.pattern);
    out.u8(scope_code(rule.scope));
}

bool read_rule(Reader& in, Rule& rule) {
    const auto allow = in.boolean();
    const auto pattern = in.text();
    const auto scope = in.u8();
    if (!allow.has_value() || !pattern.has_value() || !scope.has_value()) {
        return false;
    }
    const auto parsed_scope = scope_from_code(*scope);
    if (!parsed_scope.has_value()) {
        return false;
    }
    rule.allow = *allow;
    rule.pattern = std::move(*pattern);
    rule.scope = *parsed_scope;
    return true;
}

bool read_rules(Reader& in, std::vector<Rule>& rules) {
    size_t count = 0;
    if (!in.list(count, 3)) {
        return false;
    }
    rules.reserve(count);
    for (size_t index = 0; index < count; ++index) {
        Rule rule;
        if (!read_rule(in, rule)) {
            return false;
        }
        rules.push_back(std::move(rule));
    }
    return true;
}

void write_rules(Writer& out, std::span<const Rule> rules) {
    out.list(rules.size(), [&](Writer& writer, size_t index) { write_rule(writer, rules[index]); });
}

bool read_pairs(Reader& in, std::vector<std::pair<std::string, std::string>>& pairs) {
    size_t count = 0;
    if (!in.list(count, 8)) {
        return false;
    }
    pairs.reserve(count);
    for (size_t index = 0; index < count; ++index) {
        auto kind = in.text();
        auto pattern = in.text();
        if (!kind.has_value() || !pattern.has_value()) {
            return false;
        }
        pairs.emplace_back(std::move(*kind), std::move(*pattern));
    }
    return true;
}

void write_decision(Writer& out, const Decision& decision) {
    out.boolean(decision.matched);
    out.boolean(decision.blocked);
    out.text(decision.pattern);
    out.text(decision.domain_host);
}

}  // namespace

extern "C" {

uint32_t diting_cpp_request_call(uint32_t opcode, const uint8_t* input, size_t input_len,
                                 uint8_t** out, size_t* out_len) noexcept {
    if (out == nullptr || out_len == nullptr || (input == nullptr && input_len != 0)) {
        return 1;
    }
    try {
        const std::span<const uint8_t> data =
            input_len == 0 ? std::span<const uint8_t>{} : std::span<const uint8_t>{input, input_len};
        Reader in(data);
        Writer writer;
        switch (opcode) {
            case 0: {
                const auto kind = in.text();
                const auto pattern = in.text();
                if (!kind.has_value() || !pattern.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto rule = diting::request::normalize(*kind, *pattern);
                writer.opt(rule, [](Writer& w, const Rule& value) { write_rule(w, value); });
                break;
            }
            case 1:
            case 10: {
                std::vector<std::pair<std::string, std::string>> pairs;
                if (!read_pairs(in, pairs) || !in.at_end()) {
                    return 2;
                }
                const auto rules = opcode == 1 ? diting::request::normalize_all(pairs)
                                               : diting::request::build_rules(pairs);
                write_rules(writer, rules);
                break;
            }
            case 2: {
                const auto pattern = in.text();
                const auto haystack = in.text();
                if (!pattern.has_value() || !haystack.has_value() || !in.at_end()) {
                    return 2;
                }
                writer.boolean(diting::request::pattern_matches(*pattern, *haystack));
                break;
            }
            case 3: {
                std::vector<Rule> rules;
                if (!read_rules(in, rules)) {
                    return 2;
                }
                const auto scheme = in.text();
                const auto host = in.text();
                const auto path = in.text();
                if (!scheme.has_value() || !host.has_value() || !path.has_value() || !in.at_end()) {
                    return 2;
                }
                write_decision(writer,
                               diting::request::decide(rules, *scheme, *host, *path));
                break;
            }
            case 4: {
                std::vector<Rule> rules;
                if (!read_rules(in, rules) || !in.at_end()) {
                    return 2;
                }
                auto* index = new RuleIndex(rules);
                writer.u64(reinterpret_cast<uint64_t>(index));
                break;
            }
            case 5: {
                const auto handle = in.u64();
                if (!handle.has_value() || !in.at_end()) {
                    return 2;
                }
                delete reinterpret_cast<RuleIndex*>(*handle);
                break;
            }
            case 6:
            case 7: {
                const auto handle = in.u64();
                if (!handle.has_value() || !in.at_end() || *handle == 0) {
                    return 2;
                }
                const auto* index = reinterpret_cast<const RuleIndex*>(*handle);
                if (opcode == 6) {
                    writer.boolean(index->is_empty());
                } else {
                    writer.u64(static_cast<uint64_t>(index->len()));
                }
                break;
            }
            case 8: {
                const auto handle = in.u64();
                const auto scheme = in.text();
                const auto host = in.text();
                const auto path = in.text();
                if (!handle.has_value() || *handle == 0 || !scheme.has_value() ||
                    !host.has_value() || !path.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto* index = reinterpret_cast<const RuleIndex*>(*handle);
                write_decision(writer, index->decide(*scheme, *host, *path));
                break;
            }
            case 9: {
                const auto payload = in.bytes();
                if (!payload.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto decoded = diting::request::decode_rules(*payload);
                writer.opt(decoded, [](Writer& w, const std::vector<std::pair<std::string, std::string>>& pairs) {
                    w.list(pairs.size(), [&](Writer& item, size_t index) {
                        item.text(pairs[index].first);
                        item.text(pairs[index].second);
                    });
                });
                break;
            }
            case 11: {
                const auto payload = in.bytes();
                if (!payload.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto decoded = diting::request::decode_match(*payload);
                writer.opt(decoded, [](Writer& w, const MatchRequest& request) {
                    w.text(request.scheme);
                    w.text(request.host);
                    w.text(request.path);
                });
                break;
            }
            case 12: {
                std::vector<Rule> rules;
                if (!read_rules(in, rules)) {
                    return 2;
                }
                const auto scheme = in.text();
                const auto host = in.text();
                const auto path = in.text();
                if (!scheme.has_value() || !host.has_value() || !path.has_value() || !in.at_end()) {
                    return 2;
                }
                MatchRequest request{*scheme, *host, *path};
                writer.bytes(diting::request::encode_match(rules, request));
                break;
            }
            default:
                return 1;
        }
        return diting::ffi::wrap::finish(std::move(writer.data), out, out_len);
    } catch (...) {
        return 3;
    }
}

}
