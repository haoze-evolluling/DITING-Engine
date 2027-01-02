#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "doctest/doctest.h"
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

std::vector<uint8_t> tls_record(std::span<const uint8_t> payload) {
    std::vector<uint8_t> record = {0x16, 0x03, 0x01, static_cast<uint8_t>(payload.size() >> 8),
                                   static_cast<uint8_t>(payload.size() & 0xFF)};
    record.insert(record.end(), payload.begin(), payload.end());
    return record;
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
    return tls_record(body);
}

std::vector<uint8_t> hello_body(std::span<const uint8_t> extensions) {
    auto record = client_hello(extensions);
    return std::vector<uint8_t>(record.begin() + 5, record.end());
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
    std::vector<uint8_t> extension = {0x00, 0x00, static_cast<uint8_t>(list.size() >> 8),
                                      static_cast<uint8_t>(list.size() & 0xFF)};
    extension.insert(extension.end(), list.begin(), list.end());
    return extension;
}

std::vector<uint8_t> opaque_extension(uint16_t kind, size_t len) {
    std::vector<uint8_t> extension = {static_cast<uint8_t>(kind >> 8),
                                      static_cast<uint8_t>(kind & 0xFF),
                                      static_cast<uint8_t>(len >> 8),
                                      static_cast<uint8_t>(len & 0xFF)};
    extension.resize(extension.size() + len, 0x5a);
    return extension;
}

std::vector<uint8_t> alpn_extension(const std::vector<std::string>& protocols) {
    std::vector<uint8_t> list;
    for (const auto& protocol : protocols) {
        list.push_back(static_cast<uint8_t>(protocol.size()));
        list.insert(list.end(), protocol.begin(), protocol.end());
    }
    std::vector<uint8_t> extension = {0x00, 0x10, static_cast<uint8_t>((list.size() + 2) >> 8),
                                      static_cast<uint8_t>((list.size() + 2) & 0xFF),
                                      static_cast<uint8_t>(list.size() >> 8),
                                      static_cast<uint8_t>(list.size() & 0xFF)};
    extension.insert(extension.end(), list.begin(), list.end());
    return extension;
}

std::vector<std::string> candidates_all(std::span<const uint8_t> data) {
    return parse_tls_server_names_state(data).first.all();
}

void check_complete(const ClientHelloParse& parsed, std::string_view server_name,
                    const std::vector<std::string>& alpn) {
    REQUIRE(std::holds_alternative<ClientHelloInfo>(parsed));
    const auto& info = std::get<ClientHelloInfo>(parsed);
    CHECK(str_of(info.server_name) == server_name);
    REQUIRE(info.alpn_protocols.size() == alpn.size());
    for (size_t index = 0; index < alpn.size(); ++index) {
        CHECK(str_of(info.alpn_protocols[index]) == alpn[index]);
    }
}

struct Rng {
    uint64_t state;

    explicit Rng(uint64_t seed) : state(seed == 0 ? 1 : seed) {}

    uint64_t next() {
        uint64_t x = state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        state = x;
        return x * 0x2545'f491'4f6c'dd1dULL;
    }

    size_t below(size_t bound) {
        if (bound == 0) {
            return 0;
        }
        return static_cast<size_t>(next() % bound);
    }
};

std::vector<uint8_t> split_handshake_into_records(std::span<const uint8_t> handshake, Rng& rng) {
    std::vector<uint8_t> input;
    size_t at = 0;
    while (at < handshake.size()) {
        const size_t remaining = handshake.size() - at;
        size_t take = 1;
        switch (rng.below(4)) {
            case 0:
                take = 1;
                break;
            case 1:
                take = 2;
                break;
            case 2:
                take = std::min<size_t>(remaining, 1 + rng.below(97));
                break;
            default:
                take = std::min<size_t>(remaining, 1 + rng.below(1200));
                break;
        }
        const auto record = tls_record(handshake.subspan(at, take));
        input.insert(input.end(), record.begin(), record.end());
        at += take;
    }
    return input;
}

std::string random_host(Rng& rng, size_t index) {
    const char* labels[] = {"a", "edge", "cdn", "api", "long-label-name", "x1"};
    std::string host = std::string(labels[rng.below(6)]) + "-" + std::to_string(index);
    const size_t extra = rng.below(4);
    for (size_t i = 0; i <= extra; ++i) {
        host.push_back('.');
        host += labels[rng.below(6)];
    }
    host += ".example.test";
    return host;
}

}  // namespace

TEST_CASE("tls: parses alpn and client hello split across records") {
    std::vector<uint8_t> extensions = {0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, 'h', '2', 0x08};
    extensions.insert(extensions.end(), {'h', 't', 't', 'p', '/', '1', '.', '1'});
    const auto sni = sni_extension(span_of("split.example"));
    extensions.insert(extensions.end(), sni.begin(), sni.end());
    const auto hello = client_hello(span_of(extensions));
    const auto handshake = span_of(hello).subspan(5);
    const size_t split = 20;
    auto input = tls_record(handshake.first(split));
    const auto rest = tls_record(handshake.subspan(split));
    input.insert(input.end(), rest.begin(), rest.end());
    check_complete(parse_client_hello(span_of(input)), "split.example", {"h2", "http/1.1"});
}

TEST_CASE("tls: parser reports more input and rejects over budget") {
    const auto sni = sni_extension(span_of("example.test"));
    const auto record = client_hello(span_of(sni));
    const auto partial = span_of(record).first(12);
    CHECK(std::holds_alternative<NeedAtLeast>(parse_client_hello(partial)));
    const std::vector<uint8_t> oversized(kMaxClientHelloSize + 1, 0x16);
    CHECK(std::holds_alternative<Invalid>(parse_client_hello(span_of(oversized))));
}

TEST_CASE("tls: reads a single sni and keeps bytes as sent") {
    auto sni = sni_extension(span_of("example.com"));
    auto record = client_hello(span_of(sni));
    CHECK(str_of(parse_client_hello_sni(span_of(record))) == "example.com");
    auto upper = sni_extension(span_of("Ads.Example.COM"));
    auto upper_record = client_hello(span_of(upper));
    CHECK(str_of(parse_client_hello_sni(span_of(upper_record))) == "Ads.Example.COM");
}

TEST_CASE("tls: ignores extensions before the sni") {
    const std::vector<uint8_t> alpn = {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2'};
    std::vector<uint8_t> extensions = alpn;
    const auto sni = sni_extension(span_of("alpn.example"));
    extensions.insert(extensions.end(), sni.begin(), sni.end());
    const auto record = client_hello(span_of(extensions));
    CHECK(str_of(parse_client_hello_sni(span_of(record))) == "alpn.example");
}

TEST_CASE("tls: returns the first entry of a multi entry list") {
    auto entries = sni_extension(span_of("first.example"));
    const auto second = sni_extension(span_of("second.example"));
    entries.insert(entries.end(), second.begin() + 4, second.end());
    const size_t list_len = entries.size() - 4;
    entries[2] = static_cast<uint8_t>(list_len >> 8);
    entries[3] = static_cast<uint8_t>(list_len & 0xFF);
    const auto record = client_hello(span_of(entries));
    CHECK(str_of(parse_client_hello_sni(span_of(record))) == "first.example");
}

TEST_CASE("tls: legacy sni reader rejects malformed records") {
    CHECK(parse_client_hello_sni({}).empty());
    const std::vector<uint8_t> short_record = {0x16, 0x03, 0x01};
    CHECK(parse_client_hello_sni(span_of(short_record)).empty());
    auto sni = sni_extension(span_of("example.com"));
    auto record = client_hello(span_of(sni));
    record[0] = 0x17;
    CHECK(parse_client_hello_sni(span_of(record)).empty());

    auto clamped = client_hello(span_of(sni));
    clamped[3] = 0xff;
    clamped[4] = 0xff;
    CHECK(str_of(parse_client_hello_sni(span_of(clamped))) == "example.com");

    auto bad_session = client_hello(span_of(sni));
    bad_session[9 + 34] = 0xff;
    CHECK(parse_client_hello_sni(span_of(bad_session)).empty());

    const std::vector<uint8_t> alpn = {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2'};
    const auto alpn_record = client_hello(span_of(alpn));
    CHECK(parse_client_hello_sni(span_of(alpn_record)).empty());
    const auto empty_record = client_hello({});
    CHECK(parse_client_hello_sni(span_of(empty_record)).empty());

    auto wrong_type = sni;
    wrong_type[6] = 0x01;
    const auto wrong_type_record = client_hello(span_of(wrong_type));
    CHECK(parse_client_hello_sni(span_of(wrong_type_record)).empty());

    auto truncated = sni;
    truncated[5] = 0xff;
    const auto truncated_record = client_hello(span_of(truncated));
    CHECK(parse_client_hello_sni(span_of(truncated_record)).empty());

    const auto empty_host = sni_extension({});
    const auto empty_host_record = client_hello(span_of(empty_host));
    CHECK(parse_client_hello_sni(span_of(empty_host_record)).empty());
}

TEST_CASE("tls: finds sni after the first four kib and reads alpn later") {
    std::vector<uint8_t> extensions = {0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04};
    const auto large = opaque_extension(0x0015, 5000);
    extensions.insert(extensions.end(), large.begin(), large.end());
    const auto sni = sni_extension(span_of("late.example"));
    extensions.insert(extensions.end(), sni.begin(), sni.end());
    const auto alpn = alpn_extension({"h2", "http/1.1"});
    extensions.insert(extensions.end(), alpn.begin(), alpn.end());
    const auto record = client_hello(span_of(extensions));
    CHECK(record.size() > 4096);
    check_complete(parse_client_hello(span_of(record)), "late.example", {"h2", "http/1.1"});
}

TEST_CASE("tls: parses a hello fragmented across many records including one byte records") {
    std::vector<uint8_t> extensions = opaque_extension(0x000d, 9000);
    const auto sni = sni_extension(span_of("fragmented.example"));
    extensions.insert(extensions.end(), sni.begin(), sni.end());
    const auto alpn = alpn_extension({"http/1.1"});
    extensions.insert(extensions.end(), alpn.begin(), alpn.end());
    const auto hello = client_hello(span_of(extensions));
    const auto handshake = span_of(hello).subspan(5);
    auto input = tls_record(handshake.first(1));
    auto second = tls_record(handshake.subspan(1, 1));
    input.insert(input.end(), second.begin(), second.end());
    for (size_t at = 2; at < handshake.size(); at += 701) {
        const size_t take = std::min<size_t>(701, handshake.size() - at);
        const auto piece = tls_record(handshake.subspan(at, take));
        input.insert(input.end(), piece.begin(), piece.end());
    }
    const std::vector<size_t> ends = {1, 5, 17, input.size() / 2, input.size() - 1, input.size()};
    std::optional<size_t> completed_at;
    ClientHelloInfo completed;
    for (size_t end : ends) {
        const auto parsed = parse_client_hello(span_of(input).first(end));
        if (std::holds_alternative<ClientHelloInfo>(parsed)) {
            completed_at = end;
            completed = std::get<ClientHelloInfo>(parsed);
            break;
        }
        CHECK(std::holds_alternative<NeedAtLeast>(parsed));
    }
    REQUIRE(completed_at.has_value());
    CHECK(*completed_at == input.size());
    CHECK(str_of(completed.server_name) == "fragmented.example");
    REQUIRE(completed.alpn_protocols.size() == 1);
    CHECK(str_of(completed.alpn_protocols[0]) == "http/1.1");
}

TEST_CASE("tls: reports more input when a record header or body is split") {
    const auto sni = sni_extension(span_of("split.example"));
    const auto record = client_hello(span_of(sni));
    for (size_t cut = 1; cut < record.size(); ++cut) {
        const auto parsed = parse_client_hello(span_of(record).first(cut));
        if (std::holds_alternative<NeedAtLeast>(parsed)) {
            CHECK(std::get<NeedAtLeast>(parsed).bytes > cut);
        } else if (std::holds_alternative<ClientHelloInfo>(parsed)) {
            CHECK(cut >= record.size());
        } else {
            FAIL("cut should only need more input");
        }
    }
}

TEST_CASE("tls: rejects non tls and malformed inputs explicitly") {
    CHECK(std::holds_alternative<Invalid>(parse_client_hello(span_of("GET / HTTP/1.1\r\n\r\n"))));
    const std::vector<uint8_t> empty_record = {0x16, 0x03, 0x01, 0x00, 0x00};
    CHECK(std::holds_alternative<Invalid>(parse_client_hello(span_of(empty_record))));
    const std::vector<uint8_t> wrong_type = {0x17, 0x03, 0x01, 0x00, 0x01, 0x00};
    CHECK(std::holds_alternative<Invalid>(parse_client_hello(span_of(wrong_type))));
    auto sni = sni_extension(span_of("example.com"));
    auto wrong_handshake = client_hello(span_of(sni));
    wrong_handshake[5] = 0x02;
    CHECK(std::holds_alternative<Invalid>(parse_client_hello(span_of(wrong_handshake))));
    auto bad_extension = client_hello(span_of(sni));
    bad_extension[50] = 0x00;
    bad_extension[51] = static_cast<uint8_t>(bad_extension[51] - 1);
    CHECK(std::holds_alternative<Invalid>(parse_client_hello(span_of(bad_extension))));
    std::vector<uint8_t> declared_too_large = {0x16, 0x03, 0x01, 0xff, 0xff};
    declared_too_large.insert(declared_too_large.end(), 16, 0);
    CHECK(std::holds_alternative<Invalid>(parse_client_hello(span_of(declared_too_large))));
}

TEST_CASE("tls: an over budget client hello is invalid even when its length is consistent") {
    std::vector<uint8_t> extensions = opaque_extension(0x0001, 60'000);
    const auto sni = sni_extension(span_of("over.example"));
    extensions.insert(extensions.end(), sni.begin(), sni.end());
    const auto hello = client_hello(span_of(extensions));
    CHECK(hello.size() <= kMaxClientHelloSize);
    const size_t oversized_len = kMaxClientHelloSize + 1;
    std::vector<uint8_t> input = {0x16, 0x03, 0x01, 0x00, 0x00};
    input.resize(oversized_len, 0);
    CHECK(std::holds_alternative<Invalid>(parse_client_hello(span_of(input))));
}

TEST_CASE("tls: tri-state distinguishes incomplete from no sni") {
    const auto sni = sni_extension(span_of("example.test"));
    const auto complete = client_hello(span_of(sni));
    CHECK(parse_tls_server_name_state(span_of(complete).first(12)).second == SniState::NeedMore);
    auto [name, state] = parse_tls_server_name_state(span_of(complete));
    CHECK(state == SniState::Found);
    CHECK(name == "example.test");

    const std::vector<uint8_t> no_sni_ext = {0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04};
    const auto without_sni = client_hello(span_of(no_sni_ext));
    auto [empty_name, none_state] = parse_tls_server_name_state(span_of(without_sni));
    CHECK(empty_name.empty());
    CHECK(none_state == SniState::None);

    const std::vector<uint8_t> split_header = {0x16, 0x03, 0x01};
    CHECK(parse_tls_server_name_state(span_of(split_header)).second == SniState::NeedMore);
}

TEST_CASE("tls: a partial client hello still exposes a complete sni") {
    auto extensions = sni_extension(span_of("blocked.example"));
    const std::vector<uint8_t> alpn = {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2'};
    extensions.insert(extensions.end(), alpn.begin(), alpn.end());
    const auto hello = client_hello(span_of(extensions));
    for (size_t cut = hello.size() - 7; cut < hello.size(); ++cut) {
        auto [candidates, state] = parse_tls_server_names_state(span_of(hello).first(cut));
        CHECK(state == SniState::NeedMore);
        CHECK(candidates.first() == "blocked.example");
    }
    auto [candidates, state] =
        parse_tls_server_names_state(span_of(hello).first(hello.size() - 16));
    CHECK(state == SniState::NeedMore);
    CHECK(candidates.is_empty());
}

TEST_CASE("tls: normalizes wildcards ports and trailing dots") {
    const std::vector<std::pair<std::string_view, std::string>> cases = {
        {"Ads.Example.COM.", "ads.example.com"},
        {"*.example.test", "example.test"},
        {"example.test:443", "example.test"},
        {"*.example.test:8443", "example.test"},
    };
    for (const auto& [raw, expected] : cases) {
        const auto sni = sni_extension(span_of(raw));
        const auto record = client_hello(span_of(sni));
        auto [candidates, state] = parse_tls_server_names_state(span_of(record));
        CHECK(state == SniState::Found);
        CHECK(candidates.first() == expected);
    }
}

TEST_CASE("tls: idn names are converted to punycode") {
    const auto first = sni_extension(span_of("b\xc3\xbc" "cher.example"));
    const auto first_record = client_hello(span_of(first));
    auto [candidates, state] = parse_tls_server_names_state(span_of(first_record));
    CHECK(state == SniState::Found);
    CHECK(candidates.first() == "xn--bcher-kva.example");

    const auto two = two_entry_sni(span_of("\xe4\xbe\x8b\xe3\x81\x88.\xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88"),
                                   span_of("ascii.example"));
    const auto two_record = client_hello(span_of(two));
    CHECK(candidates_all(span_of(two_record)) ==
          std::vector<std::string>{"xn--r8jz45g.xn--zckzah", "ascii.example"});
}

TEST_CASE("tls: every distinct server name is a candidate") {
    const auto two = two_entry_sni(span_of("first.example"), span_of("second.example"));
    const auto input = client_hello(span_of(two));
    CHECK(candidates_all(span_of(input)) ==
          std::vector<std::string>{"first.example", "second.example"});

    auto extensions = sni_extension(span_of("allowed.example"));
    const auto blocked = sni_extension(span_of("blocked.example"));
    extensions.insert(extensions.end(), blocked.begin(), blocked.end());
    const auto dup_record = client_hello(span_of(extensions));
    CHECK(candidates_all(span_of(dup_record)) ==
          std::vector<std::string>{"allowed.example", "blocked.example"});

    auto same = sni_extension(span_of("same.example"));
    const auto same2 = sni_extension(span_of("same.example"));
    same.insert(same.end(), same2.begin(), same2.end());
    const auto same_record = client_hello(span_of(same));
    CHECK(candidates_all(span_of(same_record)) == std::vector<std::string>{"same.example"});
}

TEST_CASE("tls: candidate count is capped") {
    std::vector<uint8_t> extensions;
    for (int index = 0; index < 20; ++index) {
        const std::string host = "h" + std::to_string(index) + ".example";
        const auto sni = sni_extension(span_of(host));
        extensions.insert(extensions.end(), sni.begin(), sni.end());
    }
    const auto record = client_hello(span_of(extensions));
    const auto candidates = candidates_all(span_of(record));
    CHECK(candidates.size() == 8);
    CHECK(candidates[0] == "h0.example");
}

TEST_CASE("tls: a malformed extension tail keeps names already read") {
    auto extensions = sni_extension(span_of("kept.example"));
    extensions.insert(extensions.end(), {0x00, 0x2b, 0xff, 0xff});
    const auto record = client_hello(span_of(extensions));
    auto [candidates, state] = parse_tls_server_names_state(span_of(record));
    CHECK(candidates.first() == "kept.example");
    CHECK(state == SniState::Found);
}

TEST_CASE("tls: an overclaimed extension block is clamped") {
    const auto sni = sni_extension(span_of("clamped.example"));
    const auto hello = client_hello(span_of(sni));
    std::vector<uint8_t> body(hello.begin() + 5, hello.end());
    const size_t extension_len_at = 4 + 2 + 32 + 1 + 1 + 2 + 1 + 1;
    body[extension_len_at] = 0xff;
    body[extension_len_at + 1] = 0xff;
    const auto inflated = tls_record(span_of(body));
    auto [name, state] = parse_tls_server_name_state(span_of(inflated));
    CHECK(state == SniState::Found);
    CHECK(name == "clamped.example");
}

TEST_CASE("tls: ech marks the candidates as outer names") {
    for (uint16_t ech_type : {kEchExtensionType, kEchLegacyExtensionType}) {
        auto extensions = sni_extension(span_of("outer.example"));
        const auto ech = opaque_extension(ech_type, 8);
        extensions.insert(extensions.end(), ech.begin(), ech.end());
        const auto record = client_hello(span_of(extensions));
        auto [candidates, state] = parse_tls_server_names_state(span_of(record));
        CHECK(state == SniState::Ech);
        CHECK(candidates.first() == "outer.example");
    }
    auto extensions = opaque_extension(0x002b, 4);
    const auto sni = sni_extension(span_of("late-outer.example"));
    extensions.insert(extensions.end(), sni.begin(), sni.end());
    const auto ech = opaque_extension(kEchExtensionType, 4);
    extensions.insert(extensions.end(), ech.begin(), ech.end());
    const auto record = client_hello(span_of(extensions));
    CHECK(parse_tls_server_names_state(span_of(record)).second == SniState::Ech);
}

TEST_CASE("tls: change cipher spec between fragments is skipped") {
    auto extensions = sni_extension(span_of("ccs.example"));
    const auto opaque = opaque_extension(0x000d, 300);
    extensions.insert(extensions.end(), opaque.begin(), opaque.end());
    const auto handshake = hello_body(span_of(extensions));
    const size_t split = handshake.size() / 2;
    auto input = tls_record(span_of(handshake).first(split));
    input.insert(input.end(), {0x14, 0x03, 0x03, 0x00, 0x01, 0x01});
    const auto rest = tls_record(span_of(handshake).subspan(split));
    input.insert(input.end(), rest.begin(), rest.end());
    auto [name, state] = parse_tls_server_name_state(span_of(input));
    CHECK(state == SniState::Found);
    CHECK(name == "ccs.example");
}

TEST_CASE("tls: a second client hello in the flight contributes candidates") {
    const auto sni1 = sni_extension(span_of("first.example"));
    const auto first = client_hello(span_of(sni1));
    const auto sni2 = sni_extension(span_of("second.example"));
    const auto second = client_hello(span_of(sni2));
    auto input = first;
    input.insert(input.end(), second.begin(), second.end());
    CHECK(candidates_all(span_of(input)) ==
          std::vector<std::string>{"first.example", "second.example"});

    auto ech_extensions = sni_extension(span_of("second.example"));
    const auto ech_ext = opaque_extension(kEchExtensionType, 4);
    ech_extensions.insert(ech_extensions.end(), ech_ext.begin(), ech_ext.end());
    const auto body = hello_body(span_of(ech_extensions));
    std::vector<uint8_t> ech = {0x16, 0x03, 0x01, static_cast<uint8_t>(body.size() >> 8),
                                static_cast<uint8_t>(body.size() & 0xFF)};
    ech.insert(ech.end(), body.begin(), body.end());
    input.insert(input.end(), ech.begin(), ech.end());
    CHECK(parse_tls_server_names_state(span_of(input)).second == SniState::Ech);
}

TEST_CASE("tls: parse_tls_server_name only returns found names") {
    const auto sni = sni_extension(span_of("found.example"));
    const auto record = client_hello(span_of(sni));
    CHECK(parse_tls_server_name(span_of(record)).value() == "found.example");
    auto ech_extensions = sni_extension(span_of("outer.example"));
    const auto ech_ext = opaque_extension(kEchExtensionType, 4);
    ech_extensions.insert(ech_extensions.end(), ech_ext.begin(), ech_ext.end());
    const auto ech_record = client_hello(span_of(ech_extensions));
    CHECK_FALSE(parse_tls_server_name(span_of(ech_record)).has_value());
}

TEST_CASE("tls: known ech public names cover subdomains only") {
    CHECK(is_ech_public_name("cloudflare-ech.com"));
    CHECK(is_ech_public_name("x.Cloudflare-ECH.com."));
    CHECK_FALSE(is_ech_public_name("cloudflare-ech.com.evil.com"));
    CHECK_FALSE(is_ech_public_name("notcloudflare-ech.com"));
}

TEST_CASE("tls: garbage names are not candidates") {
    const std::vector<std::vector<uint8_t>> garbage = {
        vec_of("bad name.example"),
        std::vector<uint8_t>{'b', 'a', 'd', 0x00, 'n', 'a', 'm', 'e', '.', 'e', 'x', 'a', 'm',
                             'p', 'l', 'e'},
        vec_of("a..b.example"),
        vec_of(".leading.example"),
    };
    for (const auto& raw : garbage) {
        const auto sni = sni_extension(span_of(raw));
        const auto input = client_hello(span_of(sni));
        auto [candidates, state] = parse_tls_server_names_state(span_of(input));
        CAPTURE(str_of(raw));
        CHECK(candidates.is_empty());
        CHECK(state == SniState::None);
    }
}

TEST_CASE("tls: randomized fragmentation and truncation never panics or misparses") {
    Rng rng(0x5eed'c0de'2026'0001ULL);
    for (size_t case_index = 0; case_index < 64; ++case_index) {
        const std::string host = random_host(rng, case_index);
        std::vector<uint8_t> extensions;
        const size_t extra_count = rng.below(4);
        for (size_t i = 0; i <= extra_count; ++i) {
            const size_t len = rng.below(700);
            const auto ext = opaque_extension(static_cast<uint16_t>(0x0015 + rng.below(200)), len);
            extensions.insert(extensions.end(), ext.begin(), ext.end());
        }
        const auto sni = sni_extension(span_of(host));
        extensions.insert(extensions.end(), sni.begin(), sni.end());
        if (rng.below(2) == 0) {
            const auto ext = opaque_extension(0x002b, rng.below(4000));
            extensions.insert(extensions.end(), ext.begin(), ext.end());
        }
        const auto handshake = hello_body(span_of(extensions));
        const auto input = split_handshake_into_records(span_of(handshake), rng);
        auto [candidates, state] = parse_tls_server_names_state(span_of(input));
        CHECK(state == SniState::Found);
        CHECK(candidates.first() == host);
        const size_t step = std::max<size_t>(input.size() / 32, 1);
        for (size_t cut = 0; cut < input.size(); cut += step) {
            CHECK(parse_tls_server_names_state(span_of(input).first(cut)).second ==
                  SniState::NeedMore);
        }
    }
}

TEST_CASE("tls: randomized bytes and mutations never panic") {
    Rng rng(0x5eed'c0de'2026'0002ULL);
    for (int round = 0; round < 3000; ++round) {
        const size_t len = rng.below(300);
        std::vector<uint8_t> bytes;
        bytes.reserve(len);
        for (size_t i = 0; i < len; ++i) {
            bytes.push_back(static_cast<uint8_t>(rng.next() & 0xFF));
        }
        const auto first = parse_tls_server_names_state(span_of(bytes));
        const auto second = parse_tls_server_names_state(span_of(bytes));
        CHECK(first == second);
    }
    auto extensions = sni_extension(span_of("mutation.example"));
    const std::vector<uint8_t> alpn = {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2'};
    extensions.insert(extensions.end(), alpn.begin(), alpn.end());
    const auto base = client_hello(span_of(extensions));
    for (int round = 0; round < 2000; ++round) {
        auto mutated = base;
        switch (rng.below(5)) {
            case 0: {
                const size_t cut = rng.below(mutated.size());
                mutated.resize(cut);
                break;
            }
            case 1: {
                const size_t flips = rng.below(5);
                for (size_t i = 0; i <= flips; ++i) {
                    if (mutated.empty()) {
                        break;
                    }
                    const size_t at = rng.below(mutated.size());
                    mutated[at] ^= static_cast<uint8_t>(1 + rng.below(255));
                }
                break;
            }
            case 2: {
                const size_t at = rng.below(std::max<size_t>(mutated.size(), 1));
                const size_t extra = rng.below(32);
                for (size_t i = 0; i < extra; ++i) {
                    const size_t position = std::min(at, mutated.size());
                    mutated.insert(mutated.begin() + static_cast<std::ptrdiff_t>(position),
                                   static_cast<uint8_t>(rng.next() & 0xFF));
                }
                break;
            }
            case 3: {
                const size_t at = rng.below(mutated.size());
                mutated[at] = static_cast<uint8_t>(rng.next() & 0xFF);
                break;
            }
            default: {
                const size_t len = rng.below(160);
                mutated.clear();
                for (size_t i = 0; i < len; ++i) {
                    mutated.push_back(static_cast<uint8_t>(rng.next() & 0xFF));
                }
                break;
            }
        }
        const auto first = parse_tls_server_names_state(span_of(mutated));
        const auto second = parse_tls_server_names_state(span_of(mutated));
        CHECK(first == second);
        (void)parse_tls_server_name(span_of(mutated));
    }
}
