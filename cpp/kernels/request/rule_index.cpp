#include "kernels/request/request.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "kernels/request/go_compat.hpp"

namespace diting::request {
namespace {

std::string* scratch_host_path() {
    thread_local std::string value;
    return &value;
}

std::string* scratch_url() {
    thread_local std::string value;
    return &value;
}

}  // namespace

std::size_t RuleIndex::child_or_insert(Trie& trie, std::size_t node, uint8_t byte) {
    for (const auto& [candidate, next] : trie.nodes[node].children) {
        if (candidate == byte) {
            return next;
        }
    }
    const std::size_t next = trie.nodes.size();
    trie.nodes.emplace_back();
    trie.nodes[node].children.emplace_back(byte, next);
    return next;
}

std::optional<std::size_t> RuleIndex::child(const Trie& trie, std::size_t node,
                                            uint8_t byte) {
    for (const auto& [candidate, next] : trie.nodes[node].children) {
        if (candidate == byte) {
            return next;
        }
    }
    return std::nullopt;
}

bool RuleIndex::better(std::span<const Rule> rules, std::size_t current,
                       std::size_t candidate) noexcept {
    const Rule& current_rule = rules[current];
    const Rule& candidate_rule = rules[candidate];
    if (candidate_rule.pattern.size() != current_rule.pattern.size()) {
        return candidate_rule.pattern.size() > current_rule.pattern.size();
    }
    if (candidate_rule.allow != current_rule.allow) {
        return candidate_rule.allow;
    }
    return candidate < current;
}

RuleIndex::RuleIndex()
    : rules_(), url_{}, host_path_{}, path_{} {
    url_.nodes.emplace_back();
    host_path_.nodes.emplace_back();
    path_.nodes.emplace_back();
}

RuleIndex::RuleIndex(std::span<const Rule> rules)
    : rules_(rules.begin(), rules.end()), url_{}, host_path_{}, path_{} {
    url_.nodes.emplace_back();
    host_path_.nodes.emplace_back();
    path_.nodes.emplace_back();
    for (std::size_t index = 0; index < rules_.size(); ++index) {
        const Rule& rule = rules_[index];
        Trie* trie = &host_path_;
        if (rule.scope == MatchScope::Url) {
            trie = &url_;
        } else if (rule.scope == MatchScope::Path) {
            trie = &path_;
        }
        if (rule.pattern.find('*') != std::string::npos) {
            const std::string_view first =
                std::string_view(rule.pattern).substr(0, rule.pattern.find('*'));
            std::size_t node = 0;
            for (const char raw : first) {
                node = child_or_insert(*trie, node, static_cast<uint8_t>(raw));
            }
            trie->nodes[node].wildcards.push_back(index);
        } else {
            std::size_t node = 0;
            for (const char raw : rule.pattern) {
                node = child_or_insert(*trie, node, static_cast<uint8_t>(raw));
            }
            bool replace = true;
            if (trie->nodes[node].literal.has_value()) {
                replace = better(rules_, *trie->nodes[node].literal, index);
            }
            if (replace) {
                trie->nodes[node].literal = index;
            }
        }
    }
}

bool RuleIndex::is_empty() const noexcept {
    return rules_.empty();
}

std::size_t RuleIndex::len() const noexcept {
    return rules_.size();
}

Decision RuleIndex::decide(std::string_view scheme, std::string_view host,
                           std::string_view path) const {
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
    const std::string folded_path = go_compat::go_lower(effective_path);

    if (rules_.empty()) {
        return Decision{false, false, std::string(), domain_host};
    }

    const std::string scheme_lower = go_compat::go_lower(scheme);
    std::string* host_path = scratch_host_path();
    std::string* url = scratch_url();
    host_path->clear();
    host_path->append(folded);
    host_path->append(folded_path);
    url->clear();
    url->append(scheme_lower);
    url->append("://");
    url->append(folded);
    url->append(folded_path);

    std::optional<std::size_t> best;
    query(url_, *url, best);
    query(host_path_, *host_path, best);
    query(path_, folded_path, best);

    if (best.has_value()) {
        return Decision{true, !rules_[*best].allow, rules_[*best].pattern, domain_host};
    }
    return Decision{false, false, std::string(), domain_host};
}

void RuleIndex::query(const Trie& trie, std::string_view haystack,
                      std::optional<std::size_t>& best) const {
    std::size_t node = 0;
    consider_node(trie, node, haystack, best);
    for (const char raw : haystack) {
        const auto next = child(trie, node, static_cast<uint8_t>(raw));
        if (!next.has_value()) {
            break;
        }
        node = *next;
        consider_node(trie, node, haystack, best);
    }
}

void RuleIndex::consider_node(const Trie& trie, std::size_t node,
                              std::string_view haystack,
                              std::optional<std::size_t>& best) const {
    const TrieNode& current = trie.nodes[node];
    if (current.literal.has_value()) {
        consider_rule(*current.literal, best);
    }
    for (const std::size_t index : current.wildcards) {
        if (pattern_matches(rules_[index].pattern, haystack)) {
            consider_rule(index, best);
        }
    }
}

void RuleIndex::consider_rule(std::size_t index,
                              std::optional<std::size_t>& best) const {
    if (!best.has_value() || better(rules_, *best, index)) {
        best = index;
    }
}

}  // namespace diting::request
