#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "doctest/doctest.h"
#include "kernels/sniffer/internal.hpp"
#include "kernels/sniffer/sniffer.hpp"

using namespace diting::sniffer;

namespace {

std::span<const uint8_t> span_of(std::string_view text) {
    return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
}

std::span<const uint8_t> span_of(const std::vector<uint8_t>& data) {
    return {data.data(), data.size()};
}

std::vector<uint8_t> vec_of(std::string_view text) {
    return std::vector<uint8_t>(text.begin(), text.end());
}

std::string str_of(std::span<const uint8_t> data) {
    return std::string(data.begin(), data.end());
}

std::vector<std::string> hosts(std::span<const uint8_t> request) {
    return parse_http_hosts(request).all();
}

std::vector<std::string> candidates_of(std::span<const uint8_t> record) {
    return parse_tls_server_names_state(record).first.all();
}

std::vector<uint8_t> sni_extension(std::span<const uint8_t> host) {
    std::vector<uint8_t> entry = {0x00};
    entry.push_back(static_cast<uint8_t>(host.size() >> 8));
    entry.push_back(static_cast<uint8_t>(host.size() & 0xFF));
    entry.insert(entry.end(), host.begin(), host.end());
    std::vector<uint8_t> list = {static_cast<uint8_t>(entry.size() >> 8),
                                 static_cast<uint8_t>(entry.size() & 0xFF)};
    list.insert(list.end(), entry.begin(), entry.end());
    std::vector<uint8_t> extension = {0x00, 0x00, static_cast<uint8_t>(list.size() >> 8),
                                      static_cast<uint8_t>(list.size() & 0xFF)};
    extension.insert(extension.end(), list.begin(), list.end());
    return extension;
}

std::vector<uint8_t> extension(uint16_t kind, std::span<const uint8_t> payload) {
    std::vector<uint8_t> out = {static_cast<uint8_t>(kind >> 8), static_cast<uint8_t>(kind & 0xFF),
                                static_cast<uint8_t>(payload.size() >> 8),
                                static_cast<uint8_t>(payload.size() & 0xFF)};
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

std::vector<uint8_t> client_hello(std::span<const uint8_t> extensions) {
    std::vector<uint8_t> body = {0x01, 0, 0, 0, 0x03, 0x03};
    body.insert(body.end(), 32, 0);
    body.push_back(0x00);
    body.insert(body.end(), {0x00, 0x02, 0x13, 0x01});
    body.insert(body.end(), {0x01, 0x00});
    body.push_back(static_cast<uint8_t>(extensions.size() >> 8));
    body.push_back(static_cast<uint8_t>(extensions.size() & 0xFF));
    body.insert(body.end(), extensions.begin(), extensions.end());
    const size_t len = body.size() - 4;
    body[1] = static_cast<uint8_t>(len >> 16);
    body[2] = static_cast<uint8_t>(len >> 8);
    body[3] = static_cast<uint8_t>(len);
    std::vector<uint8_t> record = {0x16, 0x03, 0x01, static_cast<uint8_t>(body.size() >> 8),
                                   static_cast<uint8_t>(body.size() & 0xFF)};
    record.insert(record.end(), body.begin(), body.end());
    return record;
}

std::vector<uint8_t> hello_body(std::span<const uint8_t> extensions) {
    auto record = client_hello(extensions);
    return std::vector<uint8_t>(record.begin() + 5, record.end());
}

std::vector<uint8_t> tls_record(std::span<const uint8_t> payload) {
    std::vector<uint8_t> record = {0x16, 0x03, 0x01, static_cast<uint8_t>(payload.size() >> 8),
                                   static_cast<uint8_t>(payload.size() & 0xFF)};
    record.insert(record.end(), payload.begin(), payload.end());
    return record;
}

std::vector<uint8_t> opaque_extension(uint16_t kind, size_t len) {
    std::vector<uint8_t> out = {static_cast<uint8_t>(kind >> 8), static_cast<uint8_t>(kind & 0xFF),
                                static_cast<uint8_t>(len >> 8), static_cast<uint8_t>(len & 0xFF)};
    out.resize(out.size() + len, 0x5a);
    return out;
}

std::vector<std::vector<std::string>> rows(std::string_view filename) {
    const std::string path = std::string(DITING_FIXTURE_DIR) + "/sniffer/" + std::string(filename);
    std::ifstream input(path, std::ios::binary);
    REQUIRE(input.good());
    std::vector<std::vector<std::string>> result;
    std::string line;
    bool first = true;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (first) {
            first = false;
            continue;
        }
        if (line.empty()) {
            continue;
        }
        std::vector<std::string> fields;
        std::stringstream stream(line);
        std::string field;
        while (std::getline(stream, field, '\t')) {
            fields.push_back(field);
        }
        result.push_back(std::move(fields));
    }
    return result;
}

std::vector<uint8_t> blob(std::string_view text) {
    if (text == "-") {
        return {};
    }
    REQUIRE(text.size() % 2 == 0);
    std::vector<uint8_t> out;
    out.reserve(text.size() / 2);
    for (size_t index = 0; index < text.size(); index += 2) {
        out.push_back(static_cast<uint8_t>(std::stoul(std::string(text.substr(index, 2)), nullptr, 16)));
    }
    return out;
}

std::vector<uint8_t> two_entry_sni(std::span<const uint8_t> first, std::span<const uint8_t> second) {
    std::vector<uint8_t> entries;
    for (auto host : {first, second}) {
        entries.push_back(0x00);
        entries.push_back(static_cast<uint8_t>(host.size() >> 8));
        entries.push_back(static_cast<uint8_t>(host.size() & 0xFF));
        entries.insert(entries.end(), host.begin(), host.end());
    }
    std::vector<uint8_t> list = {static_cast<uint8_t>(entries.size() >> 8),
                                 static_cast<uint8_t>(entries.size() & 0xFF)};
    list.insert(list.end(), entries.begin(), entries.end());
    return extension(0x0000, list);
}

std::pair<uint8_t, std::vector<uint8_t>> classify_through_abi(std::span<const uint8_t> data) {
    uint8_t* pointer = nullptr;
    size_t length = 0;
    CHECK(diting_sniffer_classify(data.data(), data.size(), &pointer, &length) == kStatusOk);
    std::vector<uint8_t> payload(pointer, pointer + length);
    diting_sniffer_free_bytes(pointer, length);
    auto decoded = decode_payload(payload);
    REQUIRE(decoded.has_value());
    return {decoded->kind, std::vector<uint8_t>(decoded->host.begin(), decoded->host.end())};
}

}  // namespace

TEST_CASE("sniffer: http host normalization strips decorations") {
    CHECK(detail::clean_http_host(span_of("  Ads.Example.COM:8080 ")).value() == "ads.example.com");
    CHECK(detail::clean_http_host(span_of("*.ads.example.com.")).value() == "ads.example.com");
    CHECK(detail::clean_http_host(span_of("x@ads.example.com")).value() == "ads.example.com");
    CHECK_FALSE(detail::clean_http_host(span_of("::1")).has_value());
    CHECK_FALSE(detail::clean_http_host(span_of("[]")).has_value());
    CHECK_FALSE(detail::clean_http_host(span_of("a..b")).has_value());
    CHECK_FALSE(detail::clean_http_host(span_of("")).has_value());
}

TEST_CASE("sniffer: trim space matches go") {
    CHECK(str_of(detail::trim_space(span_of("  value \t\r\n"))) == "value");
    CHECK(str_of(detail::trim_space(span_of("\xc2\xa0value\xc2\xa0"))) == "value");
    CHECK(str_of(detail::trim_space(span_of("\xe2\x80\xa8value"))) == "\xe2\x80\xa8value");
    const std::vector<uint8_t> mid = {0xff, ' ', 0xff};
    CHECK(detail::trim_space(span_of(mid)).size() == 3);
    const std::vector<uint8_t> edge = {' ', 0xff, ' '};
    CHECK(str_of(detail::trim_space(span_of(edge))) == std::string("\xff"));
}

TEST_CASE("sniffer: candidates dedupe and cap") {
    Candidates cands;
    cands.add("a.example");
    cands.add("a.example");
    CHECK(cands.first() == "a.example");
    CHECK(cands.extra().empty());
    for (int index = 0; index < 10; ++index) {
        cands.add("h" + std::to_string(index) + ".example");
    }
    CHECK(cands.all().size() == 8);
    CHECK(cands.extra().size() == 7);
}

TEST_CASE("sniffer: tls and http ports are sniffed") {
    for (uint16_t port : {80, 443, 8443, 8080, 8888, 3128}) {
        CHECK(is_sniff_port(port));
    }
    CHECK(kSniPorts.size() == 14);
    for (uint16_t port : {22, 53, 784, 853, 3306, 5432}) {
        CHECK_FALSE(is_sniff_port(port));
    }
    CHECK(kProbeMaxBytes == 8192);
}

TEST_CASE("sniffer: payload encodes and decodes a classification") {
    const auto payload = encode_payload(kKindTls, span_of("example.com"));
    CHECK(payload[0] == kLayoutVersion);
    CHECK(payload[1] == kKindTls);
    CHECK(payload[2] == 11);
    CHECK(payload[3] == 0);
    CHECK(payload[4] == 0);
    CHECK(payload[5] == 0);
    auto decoded = decode_payload(payload);
    REQUIRE(decoded.has_value());
    CHECK(decoded->kind == kKindTls);
    CHECK(str_of(decoded->host) == "example.com");

    const auto unknown = encode_payload(kKindUnknown, {});
    auto decoded_unknown = decode_payload(unknown);
    REQUIRE(decoded_unknown.has_value());
    CHECK(decoded_unknown->kind == kKindUnknown);
    CHECK(decoded_unknown->host.empty());

    auto http_empty = decode_payload(encode_payload(kKindHttp, {}));
    REQUIRE(http_empty.has_value());
    CHECK(http_empty->kind == kKindHttp);

    CHECK_FALSE(decode_payload({}).has_value());
    CHECK_FALSE(decode_payload(std::vector<uint8_t>{kLayoutVersion, kKindTls, 0, 0}).has_value());
    CHECK_FALSE(decode_payload(std::vector<uint8_t>{kLayoutVersion + 1, kKindTls, 0, 0, 0, 0}).has_value());
    CHECK_FALSE(decode_payload(std::vector<uint8_t>{kLayoutVersion, 9, 0, 0, 0, 0}).has_value());
    CHECK_FALSE(decode_payload(std::vector<uint8_t>{kLayoutVersion, kKindHttp, 2, 0, 0, 0, 'x'}).has_value());
    CHECK_FALSE(decode_payload(std::vector<uint8_t>{kLayoutVersion, kKindHttp, 1, 0, 0, 0, 'x', 'y'}).has_value());
}

TEST_CASE("sniffer: abi version is the one go validates") {
    CHECK(diting_sniffer_abi_version() == kAbiVersion);
}

TEST_CASE("sniffer: classifies all three kinds through the abi") {
    CHECK(classify_through_abi(span_of("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")) ==
          std::pair<uint8_t, std::vector<uint8_t>>{kKindHttp, vec_of("example.com")});
    CHECK(classify_through_abi(span_of("not a request")) ==
          std::pair<uint8_t, std::vector<uint8_t>>{kKindUnknown, {}});
    const std::vector<uint8_t> tls = {0x16, 0x03, 0x01, 0x00, 0x00};
    CHECK(classify_through_abi(span_of(tls)) ==
          std::pair<uint8_t, std::vector<uint8_t>>{kKindTls, {}});
    CHECK(classify_through_abi({}) ==
          std::pair<uint8_t, std::vector<uint8_t>>{kKindUnknown, {}});
}

TEST_CASE("sniffer: null buffers are rejected") {
    uint8_t* pointer = nullptr;
    size_t length = 0;
    CHECK(diting_sniffer_classify(nullptr, 4, &pointer, &length) == kStatusBadArgument);
    CHECK(diting_sniffer_classify(span_of("abc").data(), 3, nullptr, &length) ==
          kStatusBadArgument);
    CHECK(diting_sniffer_classify(span_of("abc").data(), 3, &pointer, nullptr) ==
          kStatusBadArgument);
}

TEST_CASE("sniffer: recognizes a plain request") {
    const auto request = span_of("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n");
    CHECK(looks_like_http_request(request));
    CHECK(str_of(parse_http_host(request)) == "example.com");
    CHECK(looks_like_http_request(span_of("get /x HTTP/1.0\r\n\r\n")));
    CHECK_FALSE(looks_like_http_request(span_of("ABCDEFGHIJKLMNOP / HTTP/1.1\r\n\r\n")));
    CHECK(looks_like_http_request(span_of("ABCDEFGHIJKLMNO / HTTP/1.1\r\n\r\n")));
    CHECK_FALSE(looks_like_http_request(span_of("G3T / HTTP/1.1\r\n\r\n")));
    CHECK_FALSE(looks_like_http_request(span_of("GET HTTP/1.1\r\n\r\n")));
    CHECK_FALSE(looks_like_http_request(span_of("PRI * HTTP/2.0\r\n\r\n")));
    CHECK_FALSE(looks_like_http_request(span_of("GET /\n")));
}

TEST_CASE("sniffer: host value is trimmed and loses its port") {
    CHECK(str_of(parse_http_host(
              span_of("GET / HTTP/1.1\r\nAccept: */*\r\nHost:  ads.example.com:8080  \r\n\r\n"))) ==
          "ads.example.com");
    for (const char* header : {"Host: example.com", "host: example.com", "HOST: example.com"}) {
        const std::string request = std::string("GET / HTTP/1.1\r\n") + header + "\r\n\r\n";
        CHECK(str_of(parse_http_host(span_of(request))) == "example.com");
    }
    const std::string fold = "GET / HTTP/1.1\r\nHo\xc5\xbft: fold.example\r\n\r\n";
    CHECK(str_of(parse_http_host(span_of(fold))) == "fold.example");
}

TEST_CASE("sniffer: legacy header edge cases") {
    CHECK(parse_http_host(span_of("GET / HTTP/1.1\nHost: example.com\n\n")).empty());
    CHECK(parse_http_host(span_of("GET / HTTP/1.1\r\nHost: example.com")).empty());
    CHECK(str_of(parse_http_host(
              span_of("GET / HTTP/1.1\r\n:value\r\nHost : skipped.example\r\nHost: kept.example\r\n\r\n"))) ==
          "kept.example");
    CHECK(parse_http_host(span_of("GET / HTTP/1.1\r\nHost: ::1\r\n\r\n")).empty());
    const std::string invalid = std::string("GET / HTTP/1.1\r\nHost: ") + "\xff\xfe" + "\r\n\r\n";
    CHECK(str_of(parse_http_host(span_of(invalid))) == std::string("\xff\xfe"));
    CHECK(parse_http_host(span_of("GET / HTTP/1.1\r\nHost:\r\n\r\n")).empty());
    CHECK(parse_http_host(span_of("GET / HTTP/1.1\r\nAccept: */*\r\n\r\n")).empty());
}

TEST_CASE("sniffer: trimming matches go on bytes and runes") {
    CHECK(str_of(go_trim_space_bytes(span_of("  value \t\r\n"))) == "value");
    CHECK(str_of(go_trim_space_bytes(span_of("\xc2\xa0value\xe2\x80\xa8"))) == "value");
    const std::vector<uint8_t> mid = {0xff, ' ', 0xff};
    CHECK(go_trim_space_bytes(span_of(mid)).size() == 3);
    const std::vector<uint8_t> edge = {' ', 0xff, ' '};
    CHECK(str_of(go_trim_space_bytes(span_of(edge))) == std::string("\xff"));
}

TEST_CASE("sniffer: defaults and tri-state") {
    CHECK(hosts(span_of("GET /x HTTP/1.1\r\nHost: Ads.Example.COM:8080\r\nUser-Agent: t\r\n\r\n")) ==
          std::vector<std::string>{"ads.example.com"});
    CHECK(parse_http_hosts(span_of("garbage in garbage out")).is_empty());
    CHECK(parse_http_hosts_state(span_of("GET /x HTTP/1.1\r\n")).second == HttpHostState::NeedMore);
    CHECK(parse_http_hosts_state(span_of("GET")).second == HttpHostState::NeedMore);
    CHECK(parse_http_hosts_state(span_of("XYZ / HTTP/1.1\r\n\r\n")).second == HttpHostState::None);
    CHECK(parse_http_hosts_state(span_of("GET /x HTTP/1.1\r\nUser-Agent: t\r\n\r\n")).second ==
          HttpHostState::None);
}

TEST_CASE("sniffer: tolerated request forms") {
    CHECK(hosts(span_of("GET /x\r\nHost: ads.example.com\r\n\r\n")) ==
          std::vector<std::string>{"ads.example.com"});
    CHECK(hosts(span_of("get\t/x\tHTTP/1.1\r\nHost : ads.example.com\r\n\r\n")) ==
          std::vector<std::string>{"ads.example.com"});
    CHECK(hosts(span_of("GET /x HTTP/1.1\r\nHost:\r\n ads.example.com\r\n\r\n")) ==
          std::vector<std::string>{"ads.example.com"});
    CHECK(hosts(span_of("GET /x HTTP/1.1\r\nHost: x@ads.example.com\r\n\r\n")) ==
          std::vector<std::string>{"ads.example.com"});
    CHECK(hosts(span_of("GET /x HTTP/1.1\r\nHost: *.ads.example.com.\r\n\r\n")) ==
          std::vector<std::string>{"ads.example.com"});
    CHECK(hosts(span_of("PROPFIND /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n")) ==
          std::vector<std::string>{"ads.example.com"});
}

TEST_CASE("sniffer: prefix probe distinguishes protocols") {
    CHECK(looks_http_prefix(span_of("GE")));
    CHECK(looks_http_prefix(span_of("get /x")));
    CHECK(looks_http_prefix(span_of("XYZ")));
    CHECK_FALSE(looks_http_prefix(span_of("")));
    CHECK_FALSE(looks_http_prefix(span_of("SSH-2.0-OpenSSH_9.6\r\n")));
    const std::vector<uint8_t> binary = {0x00, 0x01, 0x02};
    CHECK_FALSE(looks_http_prefix(span_of(binary)));
}

TEST_CASE("sniffer: parser differentials are all candidates") {
    auto [c1, s1] = parse_http_hosts_state(
        span_of("GET http://ads.tracker.net/x HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n"));
    CHECK(s1 == HttpHostState::Found);
    CHECK(c1.all() == std::vector<std::string>{"ads.tracker.net", "allowed.example.com"});
    CHECK(hosts(span_of("CONNECT ads.tracker.net:443 HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n")) ==
          std::vector<std::string>{"ads.tracker.net", "allowed.example.com"});
    CHECK(hosts(span_of(
              "GET /x HTTP/1.1\r\nHost: allowed.example.com\r\nHost: ads.tracker.net\r\n\r\n")) ==
          std::vector<std::string>{"allowed.example.com", "ads.tracker.net"});
    CHECK(hosts(span_of("GET websocket://user@ads.tracker.net:8443/x HTTP/1.1\r\n\r\n")) ==
          std::vector<std::string>{"ads.tracker.net"});
    CHECK(hosts(span_of("GET /a HTTP/1.1\r\nHost: allowed.example.com\r\nContent-Length: 3\r\n\r\n"
                        "abcGET /b HTTP/1.1\r\nHost: ads.tracker.net\r\n\r\n")) ==
          std::vector<std::string>{"allowed.example.com", "ads.tracker.net"});
    CHECK(hosts(span_of("POST /a HTTP/1.1\r\nHost: allowed.example.com\r\n"
                        "Transfer-Encoding: chunked\r\n\r\nGET /b HTTP/1.1\r\nHost: ads.tracker.net\r\n\r\n")) ==
          std::vector<std::string>{"allowed.example.com"});
    CHECK(hosts(span_of("POST /a HTTP/1.1\r\nHost: allowed.example.com\r\nContent-Length: 0\r\n\r\n"
                        "GET /b\r\nHost: ads.tracker.net\r\n\r\n")) ==
          std::vector<std::string>{"allowed.example.com"});
}

TEST_CASE("sniffer: incomplete headers keep collected candidates") {
    auto [candidates, state] = parse_http_hosts_state(
        span_of("GET http://ads.tracker.net/x HTTP/1.1\r\nUser-Agent: t\r\n"));
    CHECK(state == HttpHostState::NeedMore);
    CHECK(candidates.first() == "ads.tracker.net");
    CHECK(parse_http_hosts_state(span_of("GET /x HTTP/1.1\r\nHost: ad")).second ==
          HttpHostState::NeedMore);
    CHECK(parse_http_hosts_state(span_of("G")).second == HttpHostState::NeedMore);
}

TEST_CASE("sniffer: a head over the cap judges what was collected") {
    std::string request = "GET /x HTTP/1.1\r\nHost: ads.example.com\r\nX-Pad: ";
    request.append(9000, 'a');
    auto [candidates, state] = parse_http_hosts_state(span_of(request));
    CHECK(candidates.first() == "ads.example.com");
    CHECK(state == HttpHostState::Found);
}

TEST_CASE("sniffer: generic methods need a version token") {
    for (const char* request : {
             "FOOBAR /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n",
             "X-CUSTOM_1! /x HTTP/1.0\r\nHost: ads.example.com\r\n\r\n",
             "m-SEARCH /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n",
             "FOOBAR http://ads.tracker.net/x HTTP/1.1\r\n\r\n",
         }) {
        auto [candidates, state] = parse_http_hosts_state(span_of(request));
        CHECK(state == HttpHostState::Found);
        CHECK(candidates.first().find("ads.") != std::string::npos);
    }
    CHECK(parse_http_hosts_state(span_of("EHLO mail.example.com\r\n\r\n")).second ==
          HttpHostState::None);
    CHECK(parse_http_hosts_state(span_of("FOOBAR /x XYZ/1.1\r\nHost: ads.example.com\r\n\r\n")).second ==
          HttpHostState::None);
    CHECK(parse_http_hosts_state(span_of("FOO@BAR /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n")).second ==
          HttpHostState::None);
    CHECK(parse_http_hosts_state(span_of("FOOBAR /x HT")).second == HttpHostState::NeedMore);
    CHECK(parse_http_hosts_state(span_of("FOOBAR /x ")).second == HttpHostState::NeedMore);
    CHECK(looks_http_prefix(span_of("FOOBAR /x HTTP/1.1")));
}

TEST_CASE("sniffer: h2c preface is never pinned as allow") {
    std::vector<uint8_t> preface = vec_of(kH2cPreface);
    preface.insert(preface.end(), {0, 0, 4, 4, 0, 0, 0, 0, 0});
    CHECK(is_h2c_preface(span_of(preface)));
    CHECK(looks_http_prefix(span_of(preface)));
    auto [candidates, state] = parse_http_hosts_state(span_of(preface));
    CHECK(state == HttpHostState::NeedMore);
    CHECK(candidates.first() == kH2cPrefaceMarker);
    const auto partial = span_of(kH2cPreface).first(10);
    CHECK(parse_http_hosts_state(partial).second == HttpHostState::NeedMore);
    CHECK(looks_http_prefix(partial));
}

TEST_CASE("sniffer: classify reports split and h2c") {
    const auto split = classify(span_of("GET /x HTTP/1.1\r\nHost: ad"));
    CHECK(split.incomplete);
    CHECK(split.kind == Kind::Http);
    CHECK(split.candidates == std::vector<std::string>{"ad"});
    const auto only_status_line = classify(span_of("GET /x"));
    CHECK(only_status_line.incomplete);
    CHECK(only_status_line.candidates.empty());
    const auto complete = classify(span_of("GET /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"));
    CHECK(complete.kind == Kind::Http);
    CHECK_FALSE(complete.incomplete);
    CHECK(str_of(complete.host) == "ads.example.com");
    const auto h2c = classify(span_of(kH2cPreface));
    CHECK(h2c.h2c);
    CHECK(h2c.kind == Kind::Unknown);
    CHECK(h2c.candidates.empty());
}

TEST_CASE("sniffer: the legacy host reader is unchanged") {
    CHECK(str_of(parse_http_host(
              span_of("GET / HTTP/1.1\r\nHost:  ads.example.com:8080  \r\n\r\n"))) ==
          "ads.example.com");
    CHECK(parse_http_host(span_of("GET / HTTP/1.1\nHost: x\n\n")).empty());
}

TEST_CASE("sniffer: the parser never panics on garbage") {
    uint32_t state = 0x1234'5678;
    auto next = [&state]() {
        state = state * 1'664'525u + 1'013'904'223u;
        return static_cast<uint8_t>(state >> 24);
    };
    const std::vector<std::vector<uint8_t>> seeds = {
        vec_of("GET http://ads.example.com/x HTTP/1.1\r\nHost: a.example.com\r\n\r\n"),
        vec_of("CONNECT ads.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\n\r\n"),
        vec_of(kH2cPreface),
        vec_of("POST /a HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 3\r\n\r\nabc"),
    };
    for (int round = 0; round < 3000; ++round) {
        std::vector<uint8_t> buffer;
        if (round % 3 == 0) {
            const size_t len = next() % 200;
            for (size_t index = 0; index < len; ++index) {
                buffer.push_back(next());
            }
        } else {
            buffer = seeds[round % seeds.size()];
            const int mutations = next() % 8;
            for (int m = 0; m < mutations; ++m) {
                if (!buffer.empty()) {
                    buffer[next() % buffer.size()] = next();
                }
            }
            if (next() % 2 == 0 && !buffer.empty()) {
                buffer.resize(next() % buffer.size());
            }
        }
        if (buffer.empty()) {
            buffer.push_back(next());
        }
        (void)looks_http_prefix(span_of(buffer));
        (void)parse_http_hosts_state(span_of(buffer));
        (void)parse_http_host(span_of(buffer));
        (void)classify(span_of(buffer));
    }
    CHECK(true);
}

TEST_CASE("sniffer: sni corpus matches the old parser") {
    const auto cases = rows("sni.tsv");
    CHECK(cases.size() >= 100);
    for (const auto& row : cases) {
        const auto record = blob(row[1]);
        const auto want = blob(row[2]);
        const auto got = parse_client_hello_sni(span_of(record));
        CHECK(str_of(got) == str_of(want));
    }
}

TEST_CASE("sniffer: http corpus matches the old sniffer") {
    const auto cases = rows("http.tsv");
    CHECK(cases.size() >= 80);
    for (const auto& row : cases) {
        const auto request = blob(row[1]);
        const bool want_looks = row[2] == "1";
        const auto want_host = blob(row[3]);
        CHECK(looks_like_http_request(span_of(request)) == want_looks);
        CHECK(str_of(parse_http_host(span_of(request))) == str_of(want_host));
        auto [candidates, state] = parse_http_hosts_state(span_of(request));
        bool legacy_hostname = true;
        for (uint8_t byte : want_host) {
            const bool ok = (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
                            (byte >= '0' && byte <= '9') || byte == '.' || byte == '-';
            if (!ok) {
                legacy_hostname = false;
                break;
            }
        }
        if (want_looks && !want_host.empty() && legacy_hostname) {
            CHECK(state != HttpHostState::None);
            std::string legacy(want_host.begin(), want_host.end());
            for (char& ch : legacy) {
                if (ch >= 'A' && ch <= 'Z') {
                    ch = static_cast<char>(ch + 32);
                }
            }
            bool found = false;
            for (const auto& name : candidates.all()) {
                if (name == legacy) {
                    found = true;
                    break;
                }
            }
            CHECK(found);
        }
        if (want_looks) {
            CHECK(looks_http_prefix(span_of(request)));
        }
    }
}

TEST_CASE("sniffer: normalizes mixed case wildcards ports and idn") {
    const std::vector<std::pair<std::vector<uint8_t>, std::string>> cases = {
        {vec_of("Ads.Example.COM."), "ads.example.com"},
        {vec_of("*.cdn.example.test"), "cdn.example.test"},
        {vec_of("cdn.example.test:443"), "cdn.example.test"},
        {vec_of("\xe4\xbe\x8b\xe3\x81\x88.\xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88"),
         "xn--r8jz45g.xn--zckzah"},
        {vec_of("b\xc3\xbc" "cher.example"), "xn--bcher-kva.example"},
        {vec_of("under_score.example"), "under_score.example"},
    };
    for (const auto& [raw, expected] : cases) {
        const auto extension = sni_extension(span_of(raw));
        auto [name, state] = parse_tls_server_name_state(span_of(client_hello(span_of(extension))));
        CHECK(state == SniState::Found);
        CHECK(name == expected);
    }
}

TEST_CASE("sniffer: duplicate extensions and entries are all candidates") {
    auto extensions = sni_extension(span_of("allowed.example"));
    const auto blocked = sni_extension(span_of("blocked.example"));
    extensions.insert(extensions.end(), blocked.begin(), blocked.end());
    CHECK(candidates_of(span_of(client_hello(span_of(extensions)))) ==
          std::vector<std::string>{"allowed.example", "blocked.example"});

    std::vector<uint8_t> entries;
    for (const char* host : {"h0.example", "h1.example", "h2.example"}) {
        entries.push_back(0x00);
        entries.push_back(0x00);
        entries.push_back(static_cast<uint8_t>(std::string_view(host).size()));
        entries.insert(entries.end(), host, host + std::string_view(host).size());
    }
    std::vector<uint8_t> list = {static_cast<uint8_t>(entries.size() >> 8),
                                 static_cast<uint8_t>(entries.size() & 0xFF)};
    list.insert(list.end(), entries.begin(), entries.end());
    const auto sni_ext = extension(0x0000, span_of(list));
    CHECK(candidates_of(span_of(client_hello(span_of(sni_ext)))) ==
          std::vector<std::string>{"h0.example", "h1.example", "h2.example"});
}

TEST_CASE("sniffer: ech is reported and public names stay recognizable") {
    auto extensions = sni_extension(span_of("x.cloudflare-ech.com"));
    const std::vector<uint8_t> payload(8, 0);
    const auto ech = extension(kEchExtensionType, span_of(payload));
    extensions.insert(extensions.end(), ech.begin(), ech.end());
    auto [candidates, state] = parse_tls_server_names_state(span_of(client_hello(span_of(extensions))));
    CHECK(state == SniState::Ech);
    REQUIRE_FALSE(candidates.is_empty());
    CHECK(candidates.first() == "x.cloudflare-ech.com");
    CHECK(is_ech_public_name(candidates.first()));

    const std::vector<uint8_t> legacy_payload(4, 0);
    const auto legacy = extension(kEchLegacyExtensionType, span_of(legacy_payload));
    auto legacy_extensions = sni_extension(span_of("real.example"));
    legacy_extensions.insert(legacy_extensions.end(), legacy.begin(), legacy.end());
    CHECK(parse_tls_server_names_state(span_of(client_hello(span_of(legacy_extensions)))).second ==
          SniState::Ech);
    CHECK_FALSE(is_ech_public_name("real.example"));
}
