#include <doctest/doctest.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "kernels/request/go_compat.hpp"
#include "kernels/request/request.hpp"

using namespace diting::request;

struct RuleSet;

extern "C" uint32_t diting_request_abi_version();
extern "C" uint32_t diting_request_new(const uint8_t*, size_t, RuleSet**);
extern "C" uint32_t diting_request_match(const RuleSet*, const uint8_t*, size_t,
                                         uint8_t**, size_t*);
extern "C" void diting_request_close(RuleSet*);
extern "C" void diting_request_free_bytes(uint8_t*, size_t);

namespace {

std::vector<Rule> make_rules(
    std::initializer_list<std::pair<std::string, std::string>> items) {
    std::vector<std::pair<std::string, std::string>> pairs(items.begin(), items.end());
    return normalize_all(pairs);
}

void assert_same(const std::vector<Rule>& rules,
                 const std::vector<std::tuple<std::string, std::string, std::string>>& cases) {
    const RuleIndex index(rules);
    for (const auto& [scheme, host, path] : cases) {
        CHECK(index.decide(scheme, host, path) == decide(rules, scheme, host, path));
    }
}

std::string read_fixture(const std::string& name) {
    const auto path = std::filesystem::path(DITING_FIXTURE_DIR) / "request" / name;
    std::ifstream input(path, std::ios::binary);
    REQUIRE(input.good());
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return buffer.str();
}

std::string unquote(std::string_view field) {
    if (!(field.size() >= 2 && field.front() == '"' && field.back() == '"')) {
        return std::string(field);
    }
    const std::string_view body = field.substr(1, field.size() - 2);
    std::string out;
    out.reserve(body.size());
    size_t index = 0;
    while (index < body.size()) {
        const char ch = body[index++];
        if (ch != '\\') {
            out.push_back(ch);
            continue;
        }
        if (index >= body.size()) {
            break;
        }
        const char next = body[index++];
        if (next == '"') {
            out.push_back('"');
        } else if (next == '\\') {
            out.push_back('\\');
        } else if (next == 'n') {
            out.push_back('\n');
        } else if (next == 'r') {
            out.push_back('\r');
        } else if (next == 't') {
            out.push_back('\t');
        } else {
            out.push_back(next);
        }
    }
    return out;
}

std::vector<std::vector<std::string>> rows(const std::string& name) {
    const std::string text = read_fixture(name);
    std::vector<std::vector<std::string>> result;
    std::istringstream stream(text);
    std::string line;
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            continue;
        }
        std::vector<std::string> fields;
        size_t start = 0;
        while (true) {
            const size_t tab = line.find('\t', start);
            if (tab == std::string::npos) {
                fields.push_back(unquote(line.substr(start)));
                break;
            }
            fields.push_back(unquote(line.substr(start, tab - start)));
            start = tab + 1;
        }
        result.push_back(std::move(fields));
    }
    return result;
}

void push_text(std::vector<uint8_t>& out, std::string_view text) {
    const auto length = static_cast<uint32_t>(text.size());
    for (int shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>((length >> shift) & 0xFF));
    }
    out.insert(out.end(), text.begin(), text.end());
}

std::vector<uint8_t> rules_payload(
    std::initializer_list<std::pair<std::string, std::string>> rules) {
    std::vector<uint8_t> payload;
    const auto count = static_cast<int64_t>(rules.size());
    for (int shift = 0; shift < 64; shift += 8) {
        payload.push_back(static_cast<uint8_t>((static_cast<uint64_t>(count) >> shift) & 0xFF));
    }
    for (const auto& [kind, pattern] : rules) {
        push_text(payload, kind);
        push_text(payload, pattern);
    }
    return payload;
}

std::vector<uint8_t> match_payload(std::string_view scheme, std::string_view host,
                                   std::string_view path) {
    std::vector<uint8_t> payload;
    push_text(payload, scheme);
    push_text(payload, host);
    push_text(payload, path);
    return payload;
}

RuleSet* new_handle(std::initializer_list<std::pair<std::string, std::string>> rules) {
    const auto payload = rules_payload(rules);
    RuleSet* handle = nullptr;
    const uint32_t status =
        diting_request_new(payload.empty() ? nullptr : payload.data(), payload.size(), &handle);
    REQUIRE(status == 0);
    REQUIRE(handle != nullptr);
    return handle;
}

struct FfiDecision {
    int64_t matched = 0;
    int64_t blocked = 0;
    std::string pattern;
    std::string domain_host;
};

FfiDecision ffi_match(RuleSet* handle, std::string_view scheme, std::string_view host,
                      std::string_view path) {
    const auto payload = match_payload(scheme, host, path);
    uint8_t* out = nullptr;
    size_t out_len = 0;
    const uint32_t status = diting_request_match(handle, payload.data(), payload.size(),
                                                 &out, &out_len);
    REQUIRE(status == 0);
    REQUIRE(out != nullptr);
    std::vector<uint8_t> body(out, out + out_len);
    diting_request_free_bytes(out, out_len);
    FfiDecision decision;
    size_t position = 0;
    auto take_i64 = [&]() {
        uint64_t value = 0;
        for (int index = 7; index >= 0; --index) {
            value = (value << 8) | body[position + static_cast<size_t>(index)];
        }
        position += 8;
        return static_cast<int64_t>(value);
    };
    auto take_text = [&]() {
        uint32_t length = 0;
        for (int index = 3; index >= 0; --index) {
            length = (length << 8) | body[position + static_cast<size_t>(index)];
        }
        position += 4;
        std::string text(reinterpret_cast<const char*>(body.data() + position), length);
        position += length;
        return text;
    };
    decision.matched = take_i64();
    decision.blocked = take_i64();
    decision.pattern = take_text();
    decision.domain_host = take_text();
    REQUIRE(position == body.size());
    return decision;
}

}  // namespace

TEST_CASE("request go compat helpers match go semantics") {
    using namespace diting::request::go_compat;
    CHECK(go_lower("AbC") == "abc");
    CHECK(go_lower("\u0130STANBUL") == "istanbul");
    CHECK(go_lower("ΑΣ") == "ασ");
    CHECK(go_lower("Straße") == "straße");
    CHECK(normalize_domain("example.com") == "example.com");
    CHECK(normalize_domain("Example.COM.") == "example.com");
    CHECK(normalize_domain("  ads.example.com.\t") == "ads.example.com");
    CHECK(normalize_domain("ΑΣ.com") == "ασ.com");
    CHECK(normalize_domain("\u0130stanbul.com") == "istanbul.com");
    CHECK(normalize_domain("example.com..") == "example.com.");
    CHECK(normalize_domain(".") == "");
    CHECK(normalize_domain("   ") == "");
    CHECK(go_trim_space("  \t x \n ") == "x");

    const auto ipv6 = split_host_port_ref("[::1]:443");
    REQUIRE(ipv6.has_value());
    CHECK(ipv6->first == "::1");
    CHECK(ipv6->second == "443");
    const auto host_port = split_host_port_ref("ads.test:8443");
    REQUIRE(host_port.has_value());
    CHECK(host_port->first == "ads.test");
    CHECK(host_port->second == "8443");
    CHECK(!split_host_port_ref("ads.test").has_value());
    CHECK(!split_host_port_ref("a:b:c").has_value());
    CHECK(!split_host_port_ref("[::1]").has_value());
    CHECK(!split_host_port_ref("[::1]:443:1").has_value());
    CHECK(!split_host_port_ref("a[bc]:80").has_value());
    CHECK(join_host_port_text("ads.test", "8443") == "ads.test:8443");
    CHECK(join_host_port_text("::1", "443") == "[::1]:443");
}

TEST_CASE("request rule normalization covers scheme host path and path") {
    const auto scheme = normalize("block", "https://ads.test/p");
    REQUIRE(scheme.has_value());
    CHECK(scheme->scope == MatchScope::Url);
    const auto host_path = normalize("block", "ads.test/p");
    REQUIRE(host_path.has_value());
    CHECK(host_path->scope == MatchScope::HostPath);
    const auto path = normalize("allow", "/telemetry");
    REQUIRE(path.has_value());
    CHECK(path->scope == MatchScope::Path);
    CHECK(path->allow);
    CHECK(!normalize("deny", "ads.test").has_value());
    CHECK(!normalize("block", "  ").has_value());
}

TEST_CASE("request wildcard segments must appear in order") {
    CHECK(pattern_matches("ads.test/a*b.js", "ads.test/a/x/b.js?q=1"));
    CHECK(!pattern_matches("ads.test/a*b.js", "ads.test/b.js/a"));
    CHECK(pattern_matches("ads.test/*", "ads.test/anything"));
    CHECK(pattern_matches("ads.test/", "ads.test/anything"));
}

TEST_CASE("request leading wildcards are preserved and match") {
    const auto wildcard = normalize("block", "*.ads.test/a*b.js");
    REQUIRE(wildcard.has_value());
    CHECK(wildcard->scope == MatchScope::HostPath);
    CHECK(wildcard->pattern == "*.ads.test/a*b.js");
    CHECK(wildcard->matches("https://x.ads.test/a/b.js", "x.ads.test/a/b.js", "/a/b.js"));
    CHECK(!wildcard->matches("https://ads.test/a/b.js", "ads.test/a/b.js", "/a/b.js"));

    const auto keyword = normalize("block", "*pixel*");
    REQUIRE(keyword.has_value());
    CHECK(keyword->pattern == "*pixel*");
    CHECK(keyword->matches("https://ads.test/pixel.gif", "ads.test/pixel.gif", "/pixel.gif"));

    const auto leading = normalize("block", "*domain.test/path");
    REQUIRE(leading.has_value());
    CHECK(leading->pattern == "*domain.test/path");
    CHECK(leading->matches("https://sub.domain.test/path/x", "sub.domain.test/path/x",
                           "/path/x"));
    CHECK(leading->matches("https://domain.test/path", "domain.test/path", "/path"));
}

TEST_CASE("request decide matches schemes paths ties and trailing dots") {
    const auto rules = make_rules({
        {"block", "ads.test/pixel.js"},
        {"block", "/telemetry/collect"},
        {"block", "ads.test/track"},
        {"allow", "ads.test/track/ok"},
        {"allow", "ads.test/track"},
        {"block", "https://ads.test/p"},
        {"block", "https://ads.test/spy"},
        {"block", "ads.test./track"},
        {"block", "https://port.test.:8443/p"},
    });
    const auto http = decide(rules, "http", "ads.test", "/pixel.js?x=1");
    CHECK(http.matched);
    CHECK(http.blocked);
    const auto https = decide(rules, "https", "ads.test", "/pixel.js");
    CHECK(https.matched);
    CHECK(https.blocked);
    CHECK(!decide(rules, "https", "safe.test", "/pixel.js").matched);

    const auto path_only = decide(rules, "https", "any.test", "/telemetry/collect?x=1");
    CHECK(path_only.matched);
    CHECK(path_only.blocked);
    CHECK(!decide(rules, "https", "any.test", "/other").matched);

    const auto ok = decide(rules, "https", "ads.test", "/track/ok");
    CHECK(ok.matched);
    CHECK(!ok.blocked);
    const auto tie = decide(rules, "https", "ads.test", "/track/no");
    CHECK(tie.matched);
    CHECK(!tie.blocked);

    const auto scheme_https = decide(rules, "https", "ads.test", "/p");
    CHECK(scheme_https.matched);
    CHECK(scheme_https.blocked);
    CHECK(!decide(rules, "http", "ads.test", "/p").matched);

    const auto dot = decide(rules, "https", "ads.test.", "/spy");
    CHECK(dot.matched);
    CHECK(dot.blocked);
    CHECK(dot.domain_host == "ads.test");
    const auto dot_port = decide(rules, "https", "ads.test.:443", "/spy");
    CHECK(dot_port.matched);
    CHECK(dot_port.blocked);
    CHECK(dot_port.domain_host == "ads.test");
    const auto trailing_rules = make_rules({
        {"block", "https://ads.test/spy"},
        {"block", "ads.test./track"},
        {"block", "https://port.test.:8443/p"},
    });
    const auto dot_host_path = decide(trailing_rules, "https", "ads.test.", "/track");
    CHECK(dot_host_path.matched);
    CHECK(dot_host_path.blocked);
    const auto normalized = decide({}, "https", "a.example.", "/x");
    CHECK(normalized.domain_host == "a.example");
}

TEST_CASE("request rule index matches linear decide across scopes and ties") {
    const auto rules = make_rules({
        {"block", "ads.test/track"},
        {"allow", "ads.test/track/ok"},
        {"allow", "ads.test/track"},
        {"block", "https://ads.test/p"},
        {"block", "/telemetry/*"},
        {"allow", "/telemetry/collect"},
        {"block", "*.ads.test/a*b.js"},
        {"block", "*pixel*"},
        {"block", "https://tie.test/x"},
        {"allow", "https://tie.test/x"},
        {"block", "dupe.test/x"},
        {"block", "dupe.test/x"},
    });
    const std::vector<std::tuple<std::string, std::string, std::string>> cases = {
        {"https", "ads.test", "/track/ok"},
        {"https", "ads.test", "/track/no"},
        {"http", "ads.test", "/track"},
        {"https", "ads.test:443", "/p"},
        {"http", "ads.test:443", "/p"},
        {"HTTPS", "ads.test:443", "/p"},
        {"HTTPS", "ads.test", "/p"},
        {"https", " A.Test ", "/telemetry/collect"},
        {"https", "a.test", "/telemetry/other"},
        {"https", "x.ads.test", "/a/b.js"},
        {"https", "any.test", "/pixel.gif"},
        {"https", "tie.test", "/x"},
        {"https", "dupe.test", "/x"},
        {"https", "other.test", ""},
        {"https", "a.test:8443", "/x"},
        {"https", "[::1]:443", "/x"},
        {"https", "ads.test.", "/track"},
        {"http", "ads.test.:80", "/track"},
        {"https", "a.test.:8443", "/x"},
    };
    assert_same(rules, cases);
    assert_same({}, cases);

    const auto subdomain = decide(rules, "https", "x.ads.test", "/a/b.js");
    CHECK(subdomain.matched);
    CHECK(subdomain.blocked);
    CHECK(subdomain.pattern == "*.ads.test/a*b.js");
    const auto keyword = decide(rules, "https", "any.test", "/pixel.gif");
    CHECK(keyword.matched);
    CHECK(keyword.blocked);
    CHECK(keyword.pattern == "*pixel*");
    const RuleIndex index(rules);
    CHECK(index.len() == rules.size());
    CHECK(!index.is_empty());
    CHECK(index.decide("https", "x.ads.test", "/a/b.js") == subdomain);
    CHECK(index.decide("https", "any.test", "/pixel.gif") == keyword);
}

TEST_CASE("request rule index trailing dot hosts match indexed rules") {
    const auto rules = make_rules({
        {"block", "https://ads.test/spy"},
        {"block", "ads.test./track"},
        {"block", "https://port.test.:8443/p"},
    });
    const RuleIndex index(rules);
    for (const auto& [scheme, host, path] :
         std::vector<std::tuple<std::string, std::string, std::string>>{
             {"https", "ads.test.", "/spy"},
             {"https", "ads.test.:443", "/spy"},
             {"https", "ads.test.", "/track"},
             {"https", "port.test.:8443", "/p"},
         }) {
        const auto linear = decide(rules, scheme, host, path);
        CHECK(linear.matched);
        CHECK(linear.blocked);
        CHECK(index.decide(scheme, host, path) == linear);
    }
}

TEST_CASE("request wildcard and unicode rules stay equivalent") {
    const auto rules = make_rules({
        {"block", "example.test/a*b*c"},
        {"block", "example.test/*end"},
        {"block", "example.test/pre*"},
        {"allow", "example.test/a*b"},
        {"block", "/Äpfel/*"},
        {"block", "例え.test/広告"},
    });
    assert_same(rules, {
        {"https", "example.test", "/a/x/b/y/c"},
        {"https", "example.test", "/a/b"},
        {"https", "example.test", "/the-end"},
        {"https", "example.test", "/pre"},
        {"https", "example.test", "/prefix/more"},
        {"https", "例え.test", "/広告/1"},
        {"https", "例え.test", "/広告"},
        {"https", "EXAMPLE.TEST", "/A/B/C"},
        {"https", "example.test", "/äpfel/foo"},
    });
}

TEST_CASE("request generated rule mix stays equivalent") {
    const std::vector<std::string> patterns = {
        "ads.test/x",        "ads.test/x/y",       "https://ads.test/x",
        "http://ads.test/x", "*.ads.test/*",       "*track*",
        "/a/b",              "/a/*",               "example.test/a*b",
        "example.test/a*c",  "other.test",
    };
    std::vector<std::pair<std::string, std::string>> pairs;
    for (size_t index = 0; index < patterns.size(); ++index) {
        pairs.emplace_back(index % 3 == 0 ? "allow" : "block", patterns[index]);
    }
    const auto rules = normalize_all(pairs);
    const RuleIndex index(rules);
    for (const auto scheme : {"http", "https", "HTTPS"}) {
        for (const auto host : {"ads.test", "ads.test:443", "ads.test:80", "sub.ads.test",
                                "example.test", "other.test", "other.test:8443"}) {
            for (const auto path : {"/", "/a/b", "/a/c", "/x/y", "/x", "/track/1", "/A/B"}) {
                CHECK(index.decide(scheme, host, path) == decide(rules, scheme, host, path));
            }
        }
    }
}

TEST_CASE("request payloads round trip and encode decisions") {
    const auto payload = rules_payload({
        {"block", "https://ads.example/spy"},
        {"deny", "https://dropped.example/x"},
        {"allow", "HTTPS://CDN.Example/Assets"},
    });
    const auto decoded = decode_rules(payload);
    REQUIRE(decoded.has_value());
    CHECK(decoded->size() == 3);
    const auto rules = build_rules(*decoded);
    REQUIRE(rules.size() == 2);
    CHECK(rules[0].pattern == "https://ads.example/spy");
    CHECK(rules[1].pattern == "https://cdn.example/assets");
    CHECK(rules[1].allow);

    const auto single = decode_rules(rules_payload({{"block", "https://ads.example/spy"}}));
    REQUIRE(single.has_value());
    const auto single_rules = build_rules(*single);
    const auto request = decode_match(match_payload("https", "ads.example:443", "/spy"));
    REQUIRE(request.has_value());
    const auto encoded = encode_match(single_rules, *request);
    REQUIRE(encoded.size() >= 24);
    int64_t first = 0;
    int64_t second = 0;
    for (int index = 7; index >= 0; --index) {
        first = (first << 8) | encoded[static_cast<size_t>(index)];
        second = (second << 8) | encoded[8 + static_cast<size_t>(index)];
    }
    CHECK(first == 1);
    CHECK(second == 1);
}

TEST_CASE("request malformed payloads are rejected") {
    CHECK(!decode_rules({}).has_value());
    const std::vector<uint8_t> one = {1, 0, 0, 0, 0, 0, 0, 0};
    CHECK(!decode_rules(one).has_value());
    auto payload = rules_payload({{"block", "https://a.example/x"}});
    payload.push_back(0);
    CHECK(!decode_rules(payload).has_value());
    std::vector<uint8_t> negative(8, 0xFF);
    CHECK(!decode_rules(negative).has_value());
    std::vector<uint8_t> huge = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F};
    CHECK(!decode_rules(huge).has_value());

    CHECK(!decode_match({}).has_value());
    auto match = match_payload("https", "a.example", "/x");
    match.push_back(0);
    CHECK(!decode_match(match).has_value());
    std::vector<uint8_t> truncated = {0xE8, 0x03, 0x00, 0x00};
    CHECK(!decode_match(truncated).has_value());
}

TEST_CASE("request corpus rules and matches match the old implementation") {
    size_t checked_rules = 0;
    for (const auto& row : rows("rules.tsv")) {
        const auto kept = normalize(row[0], row[1]);
        if (row[2] == "drop") {
            CHECK(!kept.has_value());
        } else {
            REQUIRE(kept.has_value());
            CHECK(kept->allow == (row[3] == "allow"));
            CHECK(kept->pattern == row[4]);
        }
        ++checked_rules;
    }
    CHECK(checked_rules == 14);

    size_t checked_matches = 0;
    for (const auto& row : rows("match.tsv")) {
        const size_t count = std::stoull(row[1]);
        std::vector<std::pair<std::string, std::string>> pairs;
        for (size_t index = 0; index < count; ++index) {
            pairs.emplace_back(row[2 + index * 2], row[2 + index * 2 + 1]);
        }
        const auto rules = normalize_all(pairs);
        const size_t tail = 2 + count * 2;
        const std::string& scheme = row[tail];
        const std::string& host = row[tail + 1];
        const std::string& path = row[tail + 2];
        const auto decision = decide(rules, scheme, host, path);
        const auto indexed = RuleIndex(rules).decide(scheme, host, path);
        CHECK(indexed == decision);
        CHECK(decision.matched == (row[tail + 3] == "true"));
        CHECK(decision.blocked == (row[tail + 4] == "true"));
        CHECK(decision.pattern == row[tail + 5]);
        CHECK(decision.domain_host == row[tail + 6]);
        ++checked_matches;
    }
    CHECK(checked_matches == 64);
}

TEST_CASE("request FFI publishes ABI and decides requests") {
    CHECK(diting_request_abi_version() == 1);
    RuleSet* handle = new_handle({
        {"block", "https://ads.example/spy"},
        {"allow", "https://ads.example/spy/allowed"},
    });
    auto decision = ffi_match(handle, "https", "ads.example", "/spy");
    CHECK(decision.matched == 1);
    CHECK(decision.blocked == 1);
    CHECK(decision.pattern == "https://ads.example/spy");
    CHECK(decision.domain_host == "ads.example");

    decision = ffi_match(handle, "https", "ads.example", "/spy/allowed");
    CHECK(decision.matched == 1);
    CHECK(decision.blocked == 0);
    CHECK(decision.pattern == "https://ads.example/spy/allowed");

    decision = ffi_match(handle, "http", "other.example", "/x");
    CHECK(decision.matched == 0);
    CHECK(decision.blocked == 0);
    CHECK(decision.pattern.empty());
    CHECK(decision.domain_host == "other.example");
    diting_request_close(handle);

    RuleSet* empty = new_handle({});
    decision = ffi_match(empty, "https", "a.example", "/");
    CHECK(decision.matched == 0);
    CHECK(decision.blocked == 0);
    CHECK(decision.domain_host == "a.example");
    diting_request_close(empty);
}

TEST_CASE("request FFI bad arguments and bad payloads are status codes") {
    RuleSet* handle = nullptr;
    CHECK(diting_request_new(nullptr, 0, nullptr) == 1);
    const uint8_t bad = 0;
    CHECK(diting_request_new(&bad, 1, &handle) == 2);
    CHECK(handle == nullptr);

    RuleSet* valid = new_handle({{"block", "https://a.example/x"}});
    uint8_t* out = nullptr;
    size_t out_len = 0;
    CHECK(diting_request_match(nullptr, &bad, 1, &out, &out_len) == 1);
    const uint8_t invalid = 0xFF;
    CHECK(diting_request_match(valid, &invalid, 1, &out, &out_len) == 2);
    CHECK(diting_request_match(valid, nullptr, 1, &out, &out_len) == 1);
    diting_request_close(valid);
    diting_request_close(nullptr);
    diting_request_free_bytes(nullptr, 0);
}
