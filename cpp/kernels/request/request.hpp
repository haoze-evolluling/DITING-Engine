#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace diting::request {

enum class MatchScope { Url, HostPath, Path };

struct Rule {
    bool allow = false;
    std::string pattern;
    MatchScope scope = MatchScope::HostPath;

    bool matches(std::string_view url, std::string_view host_path,
                 std::string_view path) const;
};

struct Decision {
    bool matched = false;
    bool blocked = false;
    std::string pattern;
    std::string domain_host;

    bool operator==(const Decision& other) const = default;
};

struct MatchRequest {
    std::string scheme;
    std::string host;
    std::string path;
};

std::optional<Rule> normalize(std::string_view kind, std::string_view pattern);
std::vector<Rule> normalize_all(
    const std::vector<std::pair<std::string, std::string>>& rules);
bool pattern_matches(std::string_view pattern, std::string_view haystack) noexcept;

Decision decide(std::span<const Rule> rules, std::string_view scheme,
                std::string_view host, std::string_view path);

class RuleIndex {
public:
    RuleIndex();
    explicit RuleIndex(std::span<const Rule> rules);

    bool is_empty() const noexcept;
    std::size_t len() const noexcept;
    Decision decide(std::string_view scheme, std::string_view host,
                    std::string_view path) const;

private:
    struct TrieNode {
        std::vector<std::pair<uint8_t, std::size_t>> children;
        std::optional<std::size_t> literal;
        std::vector<std::size_t> wildcards;
    };

    struct Trie {
        std::vector<TrieNode> nodes;
    };

    static std::size_t child_or_insert(Trie& trie, std::size_t node, uint8_t byte);
    static std::optional<std::size_t> child(const Trie& trie, std::size_t node, uint8_t byte);
    static bool better(std::span<const Rule> rules, std::size_t current,
                       std::size_t candidate) noexcept;

    void query(const Trie& trie, std::string_view haystack,
               std::optional<std::size_t>& best) const;
    void consider_node(const Trie& trie, std::size_t node, std::string_view haystack,
                       std::optional<std::size_t>& best) const;
    void consider_rule(std::size_t index, std::optional<std::size_t>& best) const;

    std::vector<Rule> rules_;
    Trie url_;
    Trie host_path_;
    Trie path_;
};

std::optional<std::vector<std::pair<std::string, std::string>>> decode_rules(
    std::span<const uint8_t> payload);
std::vector<Rule> build_rules(
    const std::vector<std::pair<std::string, std::string>>& rules);
std::optional<MatchRequest> decode_match(std::span<const uint8_t> payload);
std::vector<uint8_t> encode_match(std::span<const Rule> rules, const MatchRequest& request);

}  // namespace diting::request
