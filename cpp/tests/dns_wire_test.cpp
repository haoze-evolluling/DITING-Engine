#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "doctest/doctest.h"
#include "kernels/dns_wire/dns_wire.hpp"

using namespace diting;
using namespace diting::dns_wire;

namespace {

using Bytes = std::vector<uint8_t>;

std::span<const uint8_t> span_of(const Bytes& data) {
    return {data.data(), data.size()};
}

std::span<uint8_t> span_of(Bytes& data) {
    return {data.data(), data.size()};
}

template <size_t N>
std::span<const uint8_t> span_of(const std::array<uint8_t, N>& data) {
    return {data.data(), data.size()};
}

std::span<const uint8_t> span_of(std::string_view text) {
    return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
}

Bytes bytes_of(std::string_view text) {
    return Bytes(text.begin(), text.end());
}

void append(Bytes& out, std::span<const uint8_t> data) {
    out.insert(out.end(), data.begin(), data.end());
}

void append_u16(Bytes& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value & 0xff));
}

void append_u32(Bytes& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>((value >> 16) & 0xff));
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>(value & 0xff));
}

Bytes name_wire(std::string_view name) {
    Bytes out;
    while (!name.empty() && name.back() == '.') {
        name.remove_suffix(1);
    }
    if (name.empty()) {
        out.push_back(0);
        return out;
    }
    size_t start = 0;
    while (start <= name.size()) {
        const size_t dot = name.find('.', start);
        const size_t end = dot == std::string_view::npos ? name.size() : dot;
        const auto label = name.substr(start, end - start);
        out.push_back(static_cast<uint8_t>(label.size()));
        out.insert(out.end(), label.begin(), label.end());
        if (dot == std::string_view::npos) {
            break;
        }
        start = dot + 1;
    }
    out.push_back(0);
    return out;
}

Bytes name_wire_with(const std::vector<std::string_view>& labels) {
    Bytes out;
    for (auto label : labels) {
        out.push_back(static_cast<uint8_t>(label.size()));
        out.insert(out.end(), label.begin(), label.end());
    }
    out.push_back(0);
    return out;
}

Bytes header(uint16_t flags, uint16_t answers, uint16_t authority, uint16_t additional) {
    Bytes out;
    append_u16(out, 0x1234);
    append_u16(out, flags);
    append_u16(out, 1);
    append_u16(out, answers);
    append_u16(out, authority);
    append_u16(out, additional);
    return out;
}

Bytes query_message(std::string_view name, uint16_t qtype) {
    auto out = header(0x0100, 0, 0, 0);
    append(out, name_wire(name));
    append_u16(out, qtype);
    append_u16(out, kClassIn);
    return out;
}

Bytes record(std::string_view name, uint16_t rrtype, uint32_t ttl, std::span<const uint8_t> rdata) {
    auto out = name_wire(name);
    append_u16(out, rrtype);
    append_u16(out, kClassIn);
    append_u32(out, ttl);
    append_u16(out, static_cast<uint16_t>(rdata.size()));
    append(out, rdata);
    return out;
}

Bytes a_record(std::string_view name, uint32_t ttl, std::array<uint8_t, 4> address) {
    return record(name, kTypeA, ttl, span_of(address));
}

Bytes aaaa_record(std::string_view name, uint32_t ttl, std::array<uint8_t, 16> address) {
    return record(name, kTypeAaaa, ttl, span_of(address));
}

Bytes cname_record(std::string_view name, uint32_t ttl, std::string_view target) {
    const auto target_wire = name_wire(target);
    return record(name, kTypeCname, ttl, span_of(target_wire));
}

Bytes svcb_record(std::string_view name, uint16_t rrtype, uint32_t ttl, std::string_view target) {
    Bytes rdata;
    append_u16(rdata, 1);
    const auto target_wire = name_wire(target);
    append(rdata, target_wire);
    return record(name, rrtype, ttl, span_of(rdata));
}

Bytes opt_record(uint32_t ttl) {
    return record(".", kTypeOpt, ttl, {});
}

Bytes soa_record(std::string_view name, uint32_t ttl, uint32_t minimum) {
    Bytes rdata = name_wire("ns1.example.com.");
    append(rdata, name_wire("hostmaster.example.com."));
    append_u32(rdata, 1);
    append_u32(rdata, 7200);
    append_u32(rdata, 3600);
    append_u32(rdata, 1209600);
    append_u32(rdata, minimum);
    return record(name, kTypeSoa, ttl, span_of(rdata));
}

Bytes response(uint16_t flags, const std::vector<Bytes>& answers,
               const std::vector<Bytes>& authority, const std::vector<Bytes>& additional) {
    auto out = header(flags, static_cast<uint16_t>(answers.size()),
                      static_cast<uint16_t>(authority.size()),
                      static_cast<uint16_t>(additional.size()));
    append(out, name_wire("Query.Example."));
    append_u16(out, kTypeAaaa);
    append_u16(out, kClassIn);
    for (const auto& rr : answers) {
        append(out, rr);
    }
    for (const auto& rr : authority) {
        append(out, rr);
    }
    for (const auto& rr : additional) {
        append(out, rr);
    }
    return out;
}

uint32_t ttl_at(const Bytes& wire, uint16_t offset) {
    const auto value = read_u32(span_of(wire), offset);
    REQUIRE(value.has_value());
    return *value;
}

std::vector<uint32_t> ttl_values(const Bytes& wire, const std::vector<uint16_t>& offsets) {
    std::vector<uint32_t> values;
    for (uint16_t offset : offsets) {
        values.push_back(ttl_at(wire, offset));
    }
    return values;
}

ip::V4 v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ip::V4{{a, b, c, d}};
}

ip::V6 v6(std::array<uint8_t, 16> octets) {
    return ip::V6{octets};
}

ResourceRecord make_record(std::string name, uint16_t rtype, RData rdata) {
    return ResourceRecord(std::move(name), rtype, kClassIn, 60, std::move(rdata));
}

Bytes reply(std::string_view question, uint16_t qtype, std::vector<ResourceRecord> records) {
    MessageBuilder query_builder = MessageBuilder::query(question, qtype, kClassIn);
    const auto query = query_builder.finish();
    REQUIRE(query.has_value());
    auto reply_opt = MessageBuilder::reply_to(span_of(*query));
    REQUIRE(reply_opt.has_value());
    MessageBuilder builder = *reply_opt;
    for (auto& item : records) {
        builder.push_answer(std::move(item));
    }
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());
    return *wire;
}

Bytes ech_config(uint16_t version, std::string_view public_name) {
    Bytes config = {0x00};
    append_u16(config, 0x0020);
    append_u16(config, 3);
    config.insert(config.end(), {1, 2, 3});
    append_u16(config, 8);
    config.insert(config.end(), {0x13, 0x01, 0x00, 0x02, 0xab, 0xcd, 0xef, 0x01});
    config.push_back(0);
    config.push_back(static_cast<uint8_t>(public_name.size()));
    config.insert(config.end(), public_name.begin(), public_name.end());
    append_u16(config, 0);
    Bytes entry;
    append_u16(entry, version);
    append_u16(entry, static_cast<uint16_t>(config.size()));
    append(entry, config);
    Bytes list;
    append_u16(list, static_cast<uint16_t>(entry.size()));
    append(list, entry);
    return list;
}

}  // namespace

TEST_CASE("dns-wire: name wire helpers") {
    {
        Bytes wire;
        CHECK(pack_name("www.example.com.", wire));
        const Bytes second = {3, 's', 'u', 'b', 0xc0, 0x04};
        append(wire, second);
        const size_t root_start = wire.size();
        wire.push_back(0);
        for (size_t start : {size_t{0}, size_t{17}, root_start}) {
            const auto unpacked = unpack_name(span_of(wire), start, wire.size());
            const auto skipped = skip_name(span_of(wire), start, wire.size());
            if (unpacked.has_value()) {
                CHECK(skipped == std::optional<size_t>(unpacked->second));
            } else {
                CHECK_FALSE(skipped.has_value());
            }
        }
        const Bytes loop_wire = {0xc0, 0x00};
        CHECK_FALSE(unpack_name(span_of(loop_wire), 0, loop_wire.size()).has_value());
        CHECK_FALSE(skip_name(span_of(loop_wire), 0, loop_wire.size()).has_value());
        const Bytes truncated = {5, 'a', 'b'};
        CHECK_FALSE(unpack_name(span_of(truncated), 0, truncated.size()).has_value());
        CHECK_FALSE(skip_name(span_of(truncated), 0, truncated.size()).has_value());
    }
    {
        Bytes wire;
        CHECK(pack_name("WWW.Example.COM.", wire));
        auto parsed = read_name(span_of(wire), 0, wire.size());
        REQUIRE(parsed.has_value());
        CHECK(parsed->first == "www.example.com");
        CHECK(parsed->second == wire.size());

        const Bytes compressed = {0xc0, 0x00};
        CHECK_FALSE(read_name(span_of(compressed), 0, compressed.size()).has_value());
        const Bytes root = {0};
        auto root_parsed = read_name(span_of(root), 0, root.size());
        REQUIRE(root_parsed.has_value());
        CHECK(root_parsed->first.empty());
        CHECK(root_parsed->second == 1);

        Bytes star;
        CHECK(pack_name("*.ads.example.", star));
        CHECK_FALSE(read_name(span_of(star), 0, star.size()).has_value());
        Bytes escaped;
        CHECK(pack_name("a\\.b.example.", escaped));
        CHECK_FALSE(read_name(span_of(escaped), 0, escaped.size()).has_value());
        Bytes idn;
        CHECK(pack_name("b\xc3\xbc" "cher.example.", idn));
        auto idn_parsed = read_name(span_of(idn), 0, idn.size());
        REQUIRE(idn_parsed.has_value());
        CHECK(idn_parsed->first == "xn--bcher-kva.example");
    }
    {
        Bytes wire;
        CHECK(pack_name("example.com.", wire));
        const size_t tail = wire.size();
        const Bytes suffix = {3, 'w', 'w', 'w', 0xc0, 0x00};
        append(wire, suffix);
        CHECK(read_name(span_of(wire), tail, wire.size()).has_value());
        CHECK_FALSE(read_name(span_of(wire), tail, tail + 4).has_value());
    }
}

TEST_CASE("dns-wire: question key lowercases and joins labels") {
    const auto wire = query_message("Example.COM.", kTypeAaaa);
    const auto key = question_key(span_of(wire));
    REQUIRE(key.has_value());
    CHECK(std::string(key->key.begin(), key->key.end()) == "example.com:28:1");
    CHECK(key->name_len == 11);
    CHECK(key->qtype == kTypeAaaa);
    CHECK(key->qclass == kClassIn);

    const auto root = query_message(".", kTypeA);
    const auto root_key = question_key(span_of(root));
    REQUIRE(root_key.has_value());
    CHECK(std::string(root_key->key.begin(), root_key->key.end()) == ":1:1");
    CHECK(root_key->name_len == 0);
}

TEST_CASE("dns-wire: question key follows compression pointers") {
    auto wire = header(0x0100, 0, 0, 0);
    append(wire, Bytes{0xc0, 0x14});
    append_u16(wire, kTypeA);
    append_u16(wire, kClassIn);
    append(wire, Bytes{0, 0});
    append(wire, name_wire("A."));
    const auto key = question_key(span_of(wire));
    REQUIRE(key.has_value());
    CHECK(std::string(key->key.begin(), key->key.end()) == "a:1:1");
    CHECK(key->name_len == 1);
}

TEST_CASE("dns-wire: question key rejects broken questions") {
    CHECK_FALSE(question_key({}).has_value());
    const Bytes short_wire(11, 0);
    CHECK_FALSE(question_key(span_of(short_wire)).has_value());
    auto no_question = header(0x0100, 0, 0, 0);
    no_question[4] = 0;
    no_question[5] = 0;
    CHECK_FALSE(question_key(span_of(no_question)).has_value());
    auto reserved = header(0x0100, 0, 0, 0);
    append(reserved, Bytes{0x40, 'a', 0});
    CHECK_FALSE(question_key(span_of(reserved)).has_value());
    auto truncated = header(0x0100, 0, 0, 0);
    append(truncated, Bytes{5, 'a'});
    CHECK_FALSE(question_key(span_of(truncated)).has_value());
    auto missing_tail = header(0x0100, 0, 0, 0);
    append(missing_tail, name_wire("a."));
    append(missing_tail, Bytes{0, 1});
    CHECK_FALSE(question_key(span_of(missing_tail)).has_value());
    auto looped = header(0x0100, 0, 0, 0);
    append(looped, Bytes{0xc0, 0x0c, 0, 0, 0, 0});
    CHECK_FALSE(question_key(span_of(looped)).has_value());
}

TEST_CASE("dns-wire: response meta reads answers") {
    const std::vector<Bytes> answers = {
        a_record("query.example.", 300, {1, 2, 3, 4}),
        aaaa_record("query.example.", 60,
                    {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
        a_record("query.example.", 120, {5, 6, 7, 8}),
    };
    const auto wire = response(0x8180, answers, {}, {});
    const auto meta = parse_response(span_of(wire));
    REQUIRE(meta.has_value());
    CHECK_FALSE(meta->truncated);
    CHECK(meta->rcode == 0);
    CHECK(meta->answer_count == 3);
    CHECK(meta->min_ttl == std::optional<uint32_t>(60));
    CHECK(ttl_values(wire, meta->answer_ttl_offsets) == std::vector<uint32_t>{300, 60, 120});
    CHECK(meta->authority_ttl_offsets.empty());
    CHECK(meta->ips == std::vector<std::string>{"1.2.3.4", "2001:db8::1", "5.6.7.8"});
    CHECK(meta->resolved_ips == "1.2.3.4,2001:db8::1,5.6.7.8");
    CHECK(meta->chain_targets.empty());
}

TEST_CASE("dns-wire: response meta dedupes ips in record order") {
    const std::vector<Bytes> answers = {
        a_record("query.example.", 60, {9, 9, 9, 9}),
        a_record("query.example.", 60, {8, 8, 8, 8}),
        a_record("query.example.", 60, {9, 9, 9, 9}),
    };
    const auto wire = response(0x8180, answers, {}, {});
    const auto meta = parse_response(span_of(wire));
    REQUIRE(meta.has_value());
    CHECK(meta->ips == std::vector<std::string>{"9.9.9.9", "8.8.8.8"});
    CHECK(meta->resolved_ips == "9.9.9.9,8.8.8.8");
}

TEST_CASE("dns-wire: response meta formats ipv6 like go") {
    const std::vector<Bytes> answers = {
        aaaa_record("query.example.", 60, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}),
        aaaa_record("query.example.", 60, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
        aaaa_record("query.example.", 60,
                    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4}),
        aaaa_record("query.example.", 60,
                    {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                     0x07}),
        aaaa_record("query.example.", 60,
                    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0x02, 0x03, 0x04}),
    };
    const auto wire = response(0x8180, answers, {}, {});
    const auto meta = parse_response(span_of(wire));
    REQUIRE(meta.has_value());
    CHECK(meta->ips == std::vector<std::string>{"::", "::1", "1.2.3.4", "fe80::201:203:405:607",
                                                "::1:102:304"});
}

TEST_CASE("dns-wire: response meta accepts zero length records") {
    const std::vector<Bytes> answers = {
        record("query.example.", kTypeA, 300, {}),
        record("query.example.", kTypeAaaa, 300, {}),
        record("query.example.", kTypeCname, 300, {}),
    };
    const auto wire = response(0x8180, answers, {}, {});
    const auto meta = parse_response(span_of(wire));
    REQUIRE(meta.has_value());
    CHECK(meta->answer_count == 3);
    CHECK(meta->min_ttl == std::optional<uint32_t>(300));
    CHECK(meta->answer_ttl_offsets.size() == 3);
    CHECK(meta->ips.empty());
    CHECK(meta->chain_targets.empty());

    const std::vector<Bytes> authority = {record("example.", kTypeSoa, 30, {})};
    const auto negative = response(0x8183, {}, authority, {});
    const auto negative_meta = parse_response(span_of(negative));
    REQUIRE(negative_meta.has_value());
    CHECK(negative_meta->min_ttl == std::optional<uint32_t>(30));
    CHECK(ttl_values(negative, negative_meta->authority_ttl_offsets) == std::vector<uint32_t>{30});
}

TEST_CASE("dns-wire: response meta rejects short svcb records") {
    const std::vector<Bytes> answers = {
        record("query.example.", kTypeSvcb, 300, span_of(std::array<uint8_t, 2>{0, 1})),
    };
    CHECK_FALSE(parse_response(span_of(response(0x8180, answers, {}, {}))).has_value());

    const Bytes root_rdata = {0, 1, 0};
    const std::vector<Bytes> root_answers = {
        record("query.example.", kTypeHttps, 300, span_of(root_rdata)),
    };
    const auto meta = parse_response(span_of(response(0x8180, root_answers, {}, {})));
    REQUIRE(meta.has_value());
    CHECK(meta->chain_targets ==
          std::vector<ChainTarget>{ChainTarget{"query.example", ChainKind::Svcb}});
}

TEST_CASE("dns-wire: response meta uses soa ttl for negative answers with cnames") {
    const std::vector<Bytes> answers = {cname_record("query.example.", 300, "missing.example.")};
    const std::vector<Bytes> authority = {soa_record("example.", 60, 20)};
    const auto wire = response(0x8183, answers, authority, {});
    const auto meta = parse_response(span_of(wire));
    REQUIRE(meta.has_value());
    CHECK(meta->rcode == 3);
    CHECK(meta->answer_count == 1);
    CHECK(meta->min_ttl == std::optional<uint32_t>(300));
    CHECK(meta->negative_ttl == std::optional<uint32_t>(20));
    CHECK(ttl_values(wire, meta->answer_ttl_offsets) == std::vector<uint32_t>{300});
    CHECK(ttl_values(wire, meta->authority_ttl_offsets) == std::vector<uint32_t>{60});
}

TEST_CASE("dns-wire: response meta keeps only qname reachable chain targets") {
    const std::vector<Bytes> answers = {
        cname_record("www.example.com.", 300, "WwW.Example.COM."),
        svcb_record("query.example.", kTypeSvcb, 300, "Svc.Example."),
        svcb_record("query.example.", kTypeHttps, 300, "."),
        svcb_record("query.example.", kTypeHttps, 300, "alt.example."),
    };
    const auto wire = response(0x8180, answers, {}, {});
    const auto meta = parse_response(span_of(wire));
    REQUIRE(meta.has_value());
    CHECK(meta->chain_targets ==
          std::vector<ChainTarget>{
              ChainTarget{"svc.example", ChainKind::Svcb},
              ChainTarget{"query.example", ChainKind::Svcb},
              ChainTarget{"alt.example", ChainKind::Svcb},
          });
}

TEST_CASE("dns-wire: response meta skips opt in answers and falls back to soa") {
    const std::vector<Bytes> answers = {a_record("query.example.", 300, {1, 1, 1, 1}),
                                        opt_record(5)};
    const std::vector<Bytes> authority = {soa_record("example.", 10, 30)};
    const auto wire = response(0x8180, answers, authority, {});
    const auto meta = parse_response(span_of(wire));
    REQUIRE(meta.has_value());
    CHECK(meta->answer_count == 2);
    CHECK(meta->min_ttl == std::optional<uint32_t>(300));
    CHECK(ttl_values(wire, meta->answer_ttl_offsets) == std::vector<uint32_t>{300});
    CHECK(meta->authority_ttl_offsets.empty());

    const std::vector<Bytes> opt_only = {opt_record(5)};
    const auto wire2 = response(0x8180, opt_only, authority, {});
    const auto meta2 = parse_response(span_of(wire2));
    REQUIRE(meta2.has_value());
    CHECK(meta2->answer_count == 1);
    CHECK(meta2->min_ttl == std::optional<uint32_t>(10));
    CHECK(meta2->answer_ttl_offsets.empty());
    CHECK(meta2->authority_ttl_offsets.empty());
}

TEST_CASE("dns-wire: response meta reads negative answers") {
    const std::vector<Bytes> authority = {soa_record("example.", 0, 45)};
    const auto wire = response(0x8183, {}, authority, {});
    const auto meta = parse_response(span_of(wire));
    REQUIRE(meta.has_value());
    CHECK(meta->rcode == 3);
    CHECK(meta->answer_count == 0);
    CHECK(meta->min_ttl == std::optional<uint32_t>(45));
    CHECK(meta->answer_ttl_offsets.empty());
    CHECK(ttl_values(wire, meta->authority_ttl_offsets) == std::vector<uint32_t>{0});

    const std::vector<Bytes> authority2 = {soa_record("example.", 20, 45)};
    const auto meta2 = parse_response(span_of(response(0x8183, {}, authority2, {})));
    REQUIRE(meta2.has_value());
    CHECK(meta2->min_ttl == std::optional<uint32_t>(20));
}

TEST_CASE("dns-wire: response meta marks truncated responses") {
    const auto wire = response(0x8380, {}, {}, {});
    const auto meta = parse_response(span_of(wire));
    REQUIRE(meta.has_value());
    CHECK(meta->truncated);
    CHECK(meta->rcode == 0);
}

TEST_CASE("dns-wire: response meta rejects malformed wire") {
    CHECK_FALSE(parse_response({}).has_value());
    const Bytes short_wire(11, 0);
    CHECK_FALSE(parse_response(span_of(short_wire)).has_value());

    auto broken_question = header(0x8180, 0, 0, 0);
    append(broken_question, Bytes{9, 'a'});
    CHECK_FALSE(parse_response(span_of(broken_question)).has_value());

    auto broken_rdata = header(0x8180, 1, 0, 0);
    append(broken_rdata, name_wire("query.example."));
    append_u16(broken_rdata, kTypeAaaa);
    append_u16(broken_rdata, kClassIn);
    append(broken_rdata, name_wire("query.example."));
    append_u16(broken_rdata, kTypeA);
    append_u16(broken_rdata, kClassIn);
    append_u32(broken_rdata, 300);
    append_u16(broken_rdata, 8);
    append(broken_rdata, Bytes{1, 2, 3, 4});
    CHECK_FALSE(parse_response(span_of(broken_rdata)).has_value());

    auto rdata = name_wire("target.example.");
    rdata.push_back(0);
    const std::vector<Bytes> answers = {record("query.example.", kTypeCname, 60, span_of(rdata))};
    CHECK_FALSE(parse_response(span_of(response(0x8180, answers, {}, {}))).has_value());

    auto partial_soa = name_wire("ns1.example.");
    append(partial_soa, Bytes{0, 1});
    const std::vector<Bytes> authority = {
        record("example.", kTypeSoa, 60, span_of(partial_soa))};
    CHECK_FALSE(parse_response(span_of(response(0x8183, {}, authority, {}))).has_value());

    auto looped = header(0x8180, 1, 0, 0);
    looped[4] = 0;
    looped[5] = 0;
    append(looped, Bytes{0xc0, 0x0c});
    append_u16(looped, kTypeA);
    append_u16(looped, kClassIn);
    append_u32(looped, 60);
    append_u16(looped, 4);
    append(looped, Bytes{1, 2, 3, 4});
    CHECK_FALSE(parse_response(span_of(looped)).has_value());
}

TEST_CASE("dns-wire: response meta rejects missing declared records") {
    const Bytes a = a_record("query.example.", 300, {1, 2, 3, 4});
    const std::vector<Bytes> answers = {a};
    const auto full = response(0x8180, answers, {}, {});
    CHECK_FALSE(parse_response(span_of(full).first(full.size() - a.size())).has_value());

    auto missing_authority = full;
    missing_authority[8] = 0;
    missing_authority[9] = 1;
    CHECK_FALSE(parse_response(span_of(missing_authority)).has_value());

    auto missing_additional = full;
    missing_additional[10] = 0;
    missing_additional[11] = 1;
    CHECK_FALSE(parse_response(span_of(missing_additional)).has_value());

    auto trailing = full;
    append(trailing, Bytes{0xde, 0xad});
    CHECK_FALSE(parse_response(span_of(trailing)).has_value());
}

TEST_CASE("dns-wire: patch response replaces id and ttls") {
    const std::vector<Bytes> answers = {a_record("query.example.", 300, {1, 2, 3, 4})};
    const auto wire = response(0x8180, answers, {}, {});
    const auto meta = parse_response(span_of(wire));
    REQUIRE(meta.has_value());

    const auto patched =
        patch_response(span_of(wire), meta->answer_ttl_offsets, 0xbeef, 42);
    REQUIRE(patched.has_value());
    CHECK((*patched)[0] == 0xbe);
    CHECK((*patched)[1] == 0xef);
    CHECK(ttl_at(*patched, meta->answer_ttl_offsets[0]) == 42);
    CHECK(wire[0] == 0x12);
    CHECK(wire[1] == 0x34);
    CHECK(ttl_at(wire, meta->answer_ttl_offsets[0]) == 300);

    Bytes out(wire.size(), 0);
    CHECK(patch_response_into(span_of(wire), {}, 7, 1, span_of(out)));
    CHECK(out[0] == 0);
    CHECK(out[1] == 7);
    CHECK(ttl_at(out, meta->answer_ttl_offsets[0]) == 300);
}

TEST_CASE("dns-wire: patch response ignores out of range offsets") {
    const std::vector<Bytes> answers = {a_record("query.example.", 60, {1, 2, 3, 4})};
    const auto wire = response(0x8180, answers, {}, {});
    const std::vector<uint16_t> offsets = {0xfff0, 0xfffe};
    const auto patched = patch_response(span_of(wire), offsets, 1, 9);
    REQUIRE(patched.has_value());
    CHECK((*patched)[0] == 0);
    CHECK((*patched)[1] == 1);
    CHECK(patched->size() == wire.size());
}

TEST_CASE("dns-wire: patch response rejects short wire and small output") {
    const Bytes short_wire(11, 0);
    CHECK_FALSE(patch_response(span_of(short_wire), {}, 1, 1).has_value());
    const auto wire = response(0x8180, {}, {}, {});
    Bytes out(wire.size() - 1, 0);
    CHECK_FALSE(patch_response_into(span_of(wire), {}, 1, 1, span_of(out)));
}

TEST_CASE("dns-wire: answer records expose owner type ttl and rdata") {
    const std::vector<Bytes> answers = {
        cname_record("Query.Example.", 60, "target.example."),
        a_record("target.example.", 120, {1, 2, 3, 4}),
        aaaa_record("target.example.", 90, {0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
                                            0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20}),
    };
    const auto wire = response(0x8180, answers, {}, {});
    const auto records = parse_answer_records(span_of(wire));
    REQUIRE(records.has_value());
    CHECK(records->size() == 3);
    CHECK((*records)[0].name == "Query.Example.");
    CHECK((*records)[0].rrtype == kTypeCname);
    CHECK((*records)[0].class_ == kClassIn);
    CHECK((*records)[0].ttl == 60);
    CHECK((*records)[0].rdata == name_wire("target.example."));
    CHECK((*records)[1].name == "target.example.");
    CHECK((*records)[1].rrtype == kTypeA);
    CHECK((*records)[1].ttl == 120);
    CHECK((*records)[1].rdata == Bytes{1, 2, 3, 4});
    CHECK((*records)[2].rdata.size() == 16);
}

TEST_CASE("dns-wire: answer records stop on a record boundary") {
    const std::vector<Bytes> answers = {a_record("a.example.", 1, {0, 0, 0, 1})};
    auto wire = response(0x8180, answers, {}, {});
    wire[6] = 0;
    wire[7] = 2;
    const auto records = parse_answer_records(span_of(wire));
    REQUIRE(records.has_value());
    CHECK(records->size() == 1);
    const Bytes short_wire(11, 0);
    CHECK_FALSE(parse_answer_records(span_of(short_wire)).has_value());
}

TEST_CASE("dns-wire: pack name round trips through unpack name") {
    for (const char* name : {"example.test.", "a.b.c.d.", "local.pwhs.app.", ".",
                             "xn--fiqs8s.example.", "_dns.resolver.arpa."}) {
        Bytes wire;
        REQUIRE(pack_name(name, wire));
        const auto unpacked = unpack_name(span_of(wire), 0, wire.size());
        REQUIRE(unpacked.has_value());
        CHECK(unpacked->first == name);
        CHECK(unpacked->second == wire.size());
        CHECK(wire == name_wire(name));
    }
}

TEST_CASE("dns-wire: pack name decodes escapes") {
    Bytes literal;
    REQUIRE(pack_name("a\\.b.example.", literal));
    CHECK(literal == name_wire_with({"a.b", "example"}));
    const auto literal_unpacked = unpack_name(span_of(literal), 0, literal.size());
    REQUIRE(literal_unpacked.has_value());
    CHECK(literal_unpacked->first == "a\\.b.example.");

    Bytes numeric;
    REQUIRE(pack_name("a\\000b.example.", numeric));
    CHECK(numeric == Bytes{3, 'a', 0, 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0});
    const auto numeric_unpacked = unpack_name(span_of(numeric), 0, numeric.size());
    REQUIRE(numeric_unpacked.has_value());
    CHECK(numeric_unpacked->first == "a\\000b.example.");
}

TEST_CASE("dns-wire: question key covers only single question queries") {
    const auto single = query_message("Example.COM.", kTypeA);
    const auto key = question_key(span_of(single));
    REQUIRE(key.has_value());
    CHECK(std::string(key->key.begin(), key->key.end()) == "example.com:1:1");
    CHECK(key->name_len == 11);
    CHECK(key->qtype == kTypeA);
    CHECK(key->qclass == kClassIn);

    auto multi = single;
    multi[4] = 0;
    multi[5] = 2;
    append(multi, name_wire("second.example."));
    append_u16(multi, kTypeAaaa);
    append_u16(multi, kClassIn);
    CHECK_FALSE(question_key(span_of(multi)).has_value());

    auto empty = single;
    empty[4] = 0;
    empty[5] = 0;
    CHECK_FALSE(question_key(span_of(empty)).has_value());
}

TEST_CASE("dns-wire: pack name rejects malformed presentation") {
    for (const char* name : {"", ".leading.", "double..dot.", "trailing\\", "a\\300.example."}) {
        Bytes wire = {0xaa};
        CHECK_FALSE(pack_name(name, wire));
        CHECK(wire == Bytes{0xaa});
    }
    const std::string long_label = std::string(64, 'a') + ".example.";
    Bytes wire;
    CHECK_FALSE(pack_name(long_label, wire));
}

TEST_CASE("dns-wire: reachable cname chains are judged in order") {
    const auto wire = reply("www.example.com.", kTypeA,
                            {
                                make_record("www.example.com.", kTypeCname,
                                            RData::cname("edge.example.net.")),
                                make_record("edge.example.net.", kTypeCname,
                                            RData::cname("cdn.example.org.")),
                                make_record("cdn.example.org.", kTypeA, RData::a(v4(203, 0, 113, 7))),
                            });
    const auto chain = response_chain(span_of(wire));
    REQUIRE(chain.has_value());
    CHECK(chain->targets ==
          std::vector<ChainTarget>{
              ChainTarget{"edge.example.net", ChainKind::Cname},
              ChainTarget{"cdn.example.org", ChainKind::Cname},
          });
    CHECK(chain->addrs == std::vector<std::string>{"203.0.113.7"});
    CHECK(chain->qnames == std::vector<std::string>{"www.example.com"});
    CHECK(chain->complete);
}

TEST_CASE("dns-wire: records under an unrelated owner neither block nor are learned") {
    const auto wire = reply("www.example.com.", kTypeA,
                            {
                                make_record("unrelated.example.", kTypeCname,
                                            RData::cname("tracker.example.")),
                                make_record("unrelated.example.", kTypeA, RData::a(v4(198, 51, 100, 9))),
                                make_record("www.example.com.", kTypeA, RData::a(v4(198, 51, 100, 1))),
                            });
    const auto chain = response_chain(span_of(wire));
    REQUIRE(chain.has_value());
    CHECK(chain->targets.empty());
    CHECK(chain->addrs == std::vector<std::string>{"198.51.100.1"});
}

TEST_CASE("dns-wire: dname rewrites the queried suffix") {
    Bytes target_wire;
    REQUIRE(pack_name("c.net.", target_wire));
    const auto wire = reply("a.b.example.", kTypeA,
                            {
                                make_record("b.example.", 39, RData::raw(target_wire)),
                                make_record("a.c.net.", kTypeA, RData::a(v4(192, 0, 2, 5))),
                                make_record("other.c.net.", kTypeA, RData::a(v4(192, 0, 2, 6))),
                            });
    const auto chain = response_chain(span_of(wire));
    REQUIRE(chain.has_value());
    CHECK(chain->targets ==
          std::vector<ChainTarget>{ChainTarget{"c.net", ChainKind::Cname}});
    CHECK(chain->addrs == std::vector<std::string>{"192.0.2.5"});
}

TEST_CASE("dns-wire: dname rewrites every reachable name with the suffix") {
    const std::vector<std::string> qnames = {"a.b.example", "d.b.example"};
    const std::vector<AliasTarget> targets = {
        AliasTarget{"b.example", "c.net", ChainKind::Cname, true},
        AliasTarget{"a.c.net", "a-leaf.example", ChainKind::Cname, false},
        AliasTarget{"d.c.net", "d-leaf.example", ChainKind::Cname, false},
        AliasTarget{"other.c.net", "other-leaf.example", ChainKind::Cname, false},
    };
    const auto reachable = reachable_targets(qnames, targets);
    CHECK(reachable ==
          std::vector<ChainTarget>{
              ChainTarget{"c.net", ChainKind::Cname},
              ChainTarget{"a-leaf.example", ChainKind::Cname},
              ChainTarget{"d-leaf.example", ChainKind::Cname},
          });
}

TEST_CASE("dns-wire: self referential dname rewrites are bounded") {
    const std::vector<std::string> qnames = {"a.b.example"};
    const std::vector<AliasTarget> targets = {
        AliasTarget{"b.example", "x.b.example", ChainKind::Cname, true},
    };
    const auto reachable = reachable_targets(qnames, targets);
    CHECK(reachable ==
          std::vector<ChainTarget>{ChainTarget{"x.b.example", ChainKind::Cname}});
}

TEST_CASE("dns-wire: svcb targetnames and hints follow reachability") {
    const std::array<ip::V4, 1> addresses = {v4(192, 0, 2, 44)};
    const auto hints = SvcParam::ipv4hint(addresses);
    SvcbRData first(1, "svc.example.");
    first.params.push_back(hints);
    SvcbRData second(1, "evil.example.");
    second.params.push_back(hints);
    const auto wire = reply("service.example.", kTypeHttps,
                            {
                                make_record("service.example.", kTypeHttps,
                                            RData(HttpsData{first})),
                                make_record("other.example.", kTypeHttps,
                                            RData(HttpsData{second})),
                            });
    const auto chain = response_chain(span_of(wire));
    REQUIRE(chain.has_value());
    CHECK(chain->targets ==
          std::vector<ChainTarget>{ChainTarget{"svc.example", ChainKind::Svcb}});
    CHECK(chain->addrs == std::vector<std::string>{"192.0.2.44"});
}

TEST_CASE("dns-wire: svcb targetname dot means the owner") {
    SvcbRData data(1, ".");
    const auto wire = reply("service.example.", kTypeSvcb,
                            {make_record("service.example.", kTypeSvcb, RData(SvcbData{data}))});
    const auto chain = response_chain(span_of(wire));
    REQUIRE(chain.has_value());
    CHECK(chain->targets ==
          std::vector<ChainTarget>{ChainTarget{"service.example", ChainKind::Svcb}});
}

TEST_CASE("dns-wire: ech public names are extracted but known outer names dropped") {
    const auto real = ech_config(0xfe0d, "hidden.example");
    const auto outer = ech_config(0xfe0d, "cloudflare-ech.com");
    SvcbRData first(1, ".");
    first.params.emplace_back(kSvcbKeyEch, real);
    SvcbRData second(1, "outer.example.");
    second.params.emplace_back(kSvcbKeyEch, outer);
    const auto wire = reply("service.example.", kTypeHttps,
                            {
                                make_record("service.example.", kTypeHttps,
                                            RData(HttpsData{first})),
                                make_record("outer.example.", kTypeHttps,
                                            RData(HttpsData{second})),
                            });
    const auto chain = response_chain(span_of(wire));
    REQUIRE(chain.has_value());
    CHECK(chain->targets ==
          std::vector<ChainTarget>{
              ChainTarget{"service.example", ChainKind::Svcb},
              ChainTarget{"hidden.example", ChainKind::Svcb},
          });
}

TEST_CASE("dns-wire: a bad record is skipped and the rest is still judged") {
    const auto wire = reply("www.example.com.", kTypeA,
                            {
                                make_record("www.example.com.", kTypeCname,
                                            RData::cname("edge.example.net.")),
                                make_record("bad host.example.", kTypeA,
                                            RData::a(v4(203, 0, 113, 9))),
                                make_record("edge.example.net.", kTypeCname,
                                            RData::cname("cdn.example.org.")),
                            });
    const auto chain = response_chain(span_of(wire));
    REQUIRE(chain.has_value());
    CHECK_FALSE(chain->complete);
    CHECK(chain->targets ==
          std::vector<ChainTarget>{
              ChainTarget{"edge.example.net", ChainKind::Cname},
              ChainTarget{"cdn.example.org", ChainKind::Cname},
          });
}

TEST_CASE("dns-wire: a query is not a response and an unlocatable tail keeps results") {
    MessageBuilder query_builder = MessageBuilder::query("www.example.com.", kTypeA, kClassIn);
    const auto query = query_builder.finish();
    REQUIRE(query.has_value());
    CHECK_FALSE(response_chain(span_of(*query)).has_value());

    auto wire = reply("www.example.com.", kTypeA,
                      {make_record("www.example.com.", kTypeCname,
                                   RData::cname("edge.example.net."))});
    wire[6] = 0;
    wire[7] = 2;
    const auto chain = response_chain(span_of(wire));
    REQUIRE(chain.has_value());
    CHECK_FALSE(chain->complete);
    CHECK(chain->targets ==
          std::vector<ChainTarget>{ChainTarget{"edge.example.net", ChainKind::Cname}});
}

TEST_CASE("dns-wire: ech public names tolerate bad entries and clamp the list") {
    CHECK(ech_public_names({}).empty());
    const Bytes small = {0, 2, 0xfe, 0x0d};
    CHECK(ech_public_names(span_of(small)).empty());

    auto list = ech_config(0xfe0d, "hidden.example");
    list[0] = 0;
    list[1] = 99;
    CHECK(ech_public_names(span_of(list)) == std::vector<std::string>{"hidden.example"});

    auto draft = ech_config(0xfe01, "old.example");
    draft[4] = 0xfe;
    draft[5] = 0x01;
    CHECK(ech_public_names(span_of(draft)) == std::vector<std::string>{"old.example"});
}

TEST_CASE("dns-wire: chain corpus matches the independent encoder") {
    const std::string path =
        std::string(DITING_FIXTURE_DIR) + "/dns_wire/chain.tsv";
    std::ifstream input(path, std::ios::binary);
    REQUIRE(input.good());
    std::string line;
    bool first = true;
    int rows = 0;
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
        REQUIRE(fields.size() == 6);
        const auto wire = [&]() {
            Bytes out;
            for (size_t index = 0; index + 1 < fields[1].size(); index += 2) {
                out.push_back(static_cast<uint8_t>(
                    std::stoul(fields[1].substr(index, 2), nullptr, 16)));
            }
            return out;
        }();
        const auto join = [](const std::vector<std::string>& items) {
            if (items.empty()) {
                return std::string("-");
            }
            std::string out;
            for (size_t index = 0; index < items.size(); ++index) {
                if (index > 0) {
                    out.push_back('|');
                }
                out += items[index];
            }
            return out;
        };
        const auto chain = response_chain(span_of(wire));
        if (!chain.has_value()) {
            CHECK(fields[5] == "0");
            CHECK(fields[2] == "-");
            ++rows;
            continue;
        }
        CHECK(join(chain->qnames) == fields[2]);
        std::vector<std::string> targets;
        for (const auto& target : chain->targets) {
            targets.push_back(std::string(chain_kind_as_str(target.kind)) + ":" + target.domain);
        }
        CHECK(join(targets) == fields[3]);
        CHECK(join(chain->addrs) == fields[4]);
        CHECK(std::string(chain->complete ? "1" : "0") == fields[5]);
        ++rows;
    }
    CHECK(rows == 6);
}
