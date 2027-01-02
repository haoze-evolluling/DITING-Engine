#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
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

std::span<const uint8_t> span_of(std::string_view text) {
    return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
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
    REQUIRE(pack_name(name, out));
    return out;
}

ResourceRecord record(std::string_view name, uint16_t rtype, RData rdata) {
    return ResourceRecord(std::string(name), rtype, kClassIn, 60, std::move(rdata));
}

Bytes encode_rdata(const RData& rdata) {
    Bytes out;
    NameWriter writer;
    REQUIRE(rdata.encode(writer, out));
    return out;
}

Bytes query() {
    MessageBuilder builder = MessageBuilder::query("www.example.com.", kTypeA, kClassIn);
    builder.set_id(0x1a2b);
    auto wire = builder.finish();
    REQUIRE(wire.has_value());
    return *wire;
}

MessageBuilder reply_builder(const Bytes& query_wire) {
    auto builder = MessageBuilder::reply_to(span_of(query_wire));
    REQUIRE(builder.has_value());
    return *builder;
}

ip::V4 v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ip::V4{{a, b, c, d}};
}

ip::V6 v6_from_text(std::string_view text) {
    auto parsed = ip::parse_v6(text);
    REQUIRE(parsed.has_value());
    return *parsed;
}

std::string key_for(std::vector<std::string_view> labels) {
    std::string out;
    for (auto label : labels) {
        out.push_back(static_cast<char>(label.size()));
        out.append(label);
    }
    out.push_back('\0');
    return out;
}

}  // namespace

TEST_CASE("dns-wire build: query and reply round trip") {
    const auto wire = query();
    const auto header = parse_header(span_of(wire));
    REQUIRE(header.has_value());
    CHECK(header->id == 0x1a2b);
    CHECK_FALSE(header->is_response());
    CHECK((header->flags & 0x0100) == 0x0100);
    CHECK(header->question_count == 1);
    CHECK(header->answer_count == 0);

    const auto parsed_question = parse_question(span_of(wire), 12, true);
    REQUIRE(parsed_question.has_value());
    CHECK(parsed_question->first.name == "www.example.com.");
    CHECK(parsed_question->first.qtype == kTypeA);
    CHECK(parsed_question->first.qclass == kClassIn);
    CHECK(parsed_question->second == wire.size());

    auto builder = reply_builder(wire);
    builder.set_authoritative(true);
    builder.set_recursion_available(true);
    builder.push_answer(
        record("www.example.com.", kTypeA, RData::a(v4(1, 2, 3, 4))));
    const auto reply = builder.finish();
    REQUIRE(reply.has_value());

    const auto reply_header = parse_header(span_of(*reply));
    REQUIRE(reply_header.has_value());
    CHECK(reply_header->id == 0x1a2b);
    CHECK(reply_header->is_response());
    CHECK((reply_header->flags & 0x0100) == 0x0100);
    CHECK((reply_header->flags & 0x0400) == 0x0400);
    CHECK((reply_header->flags & 0x0080) == 0x0080);
    CHECK(reply_header->question_count == 1);
    CHECK(reply_header->answer_count == 1);
    const auto reply_question = parse_question(span_of(*reply), 12, true);
    REQUIRE(reply_question.has_value());
    CHECK(reply_question->first == parsed_question->first);
    const auto meta = parse_response(span_of(*reply));
    REQUIRE(meta.has_value());
    CHECK(meta->ips == std::vector<std::string>{"1.2.3.4"});
}

TEST_CASE("dns-wire build: rcode and truncated flags are encoded") {
    auto builder = reply_builder(query());
    builder.set_rcode(3);
    builder.set_truncated(true);
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());
    const auto header = parse_header(span_of(*wire));
    REQUIRE(header.has_value());
    CHECK((header->flags & 0x000f) == 3);
    CHECK((header->flags & 0x0200) == 0x0200);
}

TEST_CASE("dns-wire build: reply to copies cd and rejects non queries") {
    MessageBuilder query_builder = MessageBuilder::query("example.test.", kTypeA, kClassIn);
    query_builder.set_checking_disabled(true);
    const auto query_wire = query_builder.finish();
    REQUIRE(query_wire.has_value());

    auto reply = reply_builder(*query_wire);
    const auto reply_wire = reply.finish();
    REQUIRE(reply_wire.has_value());
    const auto header = parse_header(span_of(*reply_wire));
    REQUIRE(header.has_value());
    CHECK((header->flags & 0x0010) == 0x0010);
    CHECK(header->is_response());

    auto marked_response = *query_wire;
    marked_response[2] = static_cast<uint8_t>(marked_response[2] | 0x80);
    CHECK_FALSE(MessageBuilder::reply_to(span_of(marked_response)).has_value());

    auto no_question = *query_wire;
    no_question[4] = 0;
    no_question[5] = 0;
    CHECK_FALSE(MessageBuilder::reply_to(span_of(no_question)).has_value());

    auto two_questions = *query_wire;
    two_questions[4] = 0;
    two_questions[5] = 2;
    CHECK_FALSE(MessageBuilder::reply_to(span_of(two_questions)).has_value());
    CHECK_FALSE(MessageBuilder::reply_to({}).has_value());
}

TEST_CASE("dns-wire build: rdata encoders emit expected wire bytes") {
    CHECK(encode_rdata(RData::a(v4(192, 0, 2, 1))) == Bytes{192, 0, 2, 1});
    const ip::V6 localhost{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
    CHECK(encode_rdata(RData::aaaa(localhost)) ==
          Bytes{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    CHECK(encode_rdata(RData::cname("target.example.")) == name_wire("target.example."));
    CHECK(encode_rdata(RData::ptr("ptr.example.")) == name_wire("ptr.example."));
    CHECK(encode_rdata(RData::ns("ns.example.")) == name_wire("ns.example."));

    Bytes soa = name_wire("ns1.test.");
    append(soa, name_wire("hostmaster.invalid."));
    for (uint32_t value : {1u, 2u, 3u, 4u, 5u}) {
        append_u32(soa, value);
    }
    CHECK(encode_rdata(RData(SoaData{"ns1.test.", "hostmaster.invalid.", 1, 2, 3, 4, 5})) == soa);

    Bytes mx;
    append_u16(mx, 10);
    append(mx, name_wire("mail.example."));
    CHECK(encode_rdata(RData(MxData{10, "mail.example."})) == mx);

    CHECK(encode_rdata(RData::txt({"hello", "world"})) == Bytes{5, 'h', 'e', 'l', 'l', 'o', 5, 'w', 'o', 'r', 'l', 'd'});

    Bytes srv;
    append_u16(srv, 1);
    append_u16(srv, 2);
    append_u16(srv, 443);
    append(srv, name_wire("target.example."));
    CHECK(encode_rdata(RData(SrvData{1, 2, 443, "target.example."})) == srv);

    CHECK(encode_rdata(RData(HinfoData{"x86", "linux"})) ==
          Bytes{3, 'x', '8', '6', 5, 'l', 'i', 'n', 'u', 'x'});

    Bytes caa = {0, 5};
    append(caa, span_of(std::string_view("issue")));
    append(caa, span_of(std::string_view("letsencrypt.org")));
    CHECK(encode_rdata(RData(CaaData{0, "issue", Bytes{'l', 'e', 't', 's', 'e', 'n', 'c', 'r', 'y', 'p', 't', '.', 'o', 'r', 'g'}})) == caa);

    Bytes naptr;
    append_u16(naptr, 100);
    append_u16(naptr, 10);
    append(naptr, Bytes{1, 'S'});
    append(naptr, Bytes{7, 'S', 'I', 'P', '+', 'D', '2', 'U'});
    naptr.push_back(0);
    append(naptr, name_wire("sip.example."));
    CHECK(encode_rdata(RData(NaptrData{100, 10, "S", "SIP+D2U", "", "sip.example."})) == naptr);

    CHECK(encode_rdata(RData::raw({0xde, 0xad})) == Bytes{0xde, 0xad});
}

TEST_CASE("dns-wire build: svc param helpers and svcb encoding") {
    const auto alpn = SvcParam::alpn({"h2", "h3"});
    REQUIRE(alpn.has_value());
    CHECK(alpn->value == Bytes{2, 'h', '2', 2, 'h', '3'});
    CHECK(SvcParam::port(443).value == Bytes{0x01, 0xbb});
    CHECK(SvcParam::dohpath("/dns-query").value ==
          Bytes{'/', 'd', 'n', 's', '-', 'q', 'u', 'e', 'r', 'y'});
    const std::array<ip::V4, 1> v4_addresses = {v4(1, 2, 3, 4)};
    CHECK(SvcParam::ipv4hint(v4_addresses).value == Bytes{1, 2, 3, 4});
    const ip::V6 localhost{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
    const std::array<ip::V6, 1> v6_addresses = {localhost};
    CHECK(SvcParam::ipv6hint(v6_addresses).value ==
          Bytes{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    CHECK(SvcParam::no_default_alpn().value.empty());

    SvcbRData data(1, "svc.example.");
    data.push(SvcParam::port(443)).push(*SvcParam::alpn({"h2"}));
    Bytes expected;
    append_u16(expected, 1);
    append(expected, name_wire("svc.example."));
    append(expected, Bytes{0x00, 0x01, 0x00, 0x03, 0x02, 'h', '2'});
    append(expected, Bytes{0x00, 0x03, 0x00, 0x02, 0x01, 0xbb});
    CHECK(encode_rdata(RData(SvcbData{data})) == expected);
    CHECK(encode_rdata(RData(HttpsData{data})) == expected);

    SvcbRData duplicate(1, ".");
    duplicate.push(SvcParam::port(1)).push(SvcParam::port(2));
    Bytes out;
    NameWriter writer;
    CHECK_FALSE(RData(SvcbData{duplicate}).encode(writer, out));
}

TEST_CASE("dns-wire build: alpn identifiers are validated at the u8 boundary") {
    const std::string longest(255, 'a');
    const auto param = SvcParam::alpn({longest});
    REQUIRE(param.has_value());
    CHECK(param->value[0] == 0xff);
    CHECK(param->value.size() == 256);
    CHECK_FALSE(SvcParam::alpn({std::string(256, 'a')}).has_value());
    CHECK_FALSE(SvcParam::alpn({""}).has_value());
    CHECK_FALSE(SvcParam::alpn({"h2", std::string(256, 'a')}).has_value());
}

TEST_CASE("dns-wire build: synthesized response parses with existing readers") {
    SvcbRData https_data(1, "alt.example.net.");
    https_data.push(*SvcParam::alpn({"h2"}));
    auto builder = reply_builder(query());
    builder.push_answer(record("www.example.com.", kTypeCname, RData::cname("edge.example.net.")));
    builder.push_answer(record("edge.example.net.", kTypeA, RData::a(v4(203, 0, 113, 7))));
    builder.push_answer(record("edge.example.net.", kTypeHttps, RData(HttpsData{https_data})));
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());

    const auto meta = parse_response(span_of(*wire));
    REQUIRE(meta.has_value());
    CHECK(meta->ips == std::vector<std::string>{"203.0.113.7"});
    CHECK(meta->chain_targets ==
          std::vector<ChainTarget>{
              ChainTarget{"edge.example.net", ChainKind::Cname},
              ChainTarget{"alt.example.net", ChainKind::Svcb},
          });

    const auto records = parse_answer_records(span_of(*wire));
    REQUIRE(records.has_value());
    CHECK(records->size() == 3);
    CHECK((*records)[0].name == "www.example.com.");
    CHECK((*records)[0].rrtype == kTypeCname);
    CHECK((*records)[1].rdata == Bytes{203, 0, 113, 7});
    CHECK((*records)[2].name == "edge.example.net.");
    CHECK((*records)[2].rrtype == kTypeHttps);
}

TEST_CASE("dns-wire build: repeated owner names use compression pointers") {
    auto builder = reply_builder(query());
    builder.push_answer(record("www.example.com.", kTypeA, RData::a(v4(1, 1, 1, 1))));
    builder.push_answer(record("www.example.com.", kTypeA, RData::a(v4(2, 2, 2, 2))));
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());

    const auto records = parse_answer_records(span_of(*wire));
    REQUIRE(records.has_value());
    CHECK(records->size() == 2);
    CHECK((*records)[0].name == "www.example.com.");
    CHECK((*records)[1].name == "www.example.com.");
    size_t pointers = 0;
    for (size_t index = 0; index + 1 < wire->size(); ++index) {
        if ((*wire)[index] == 0xc0 && (*wire)[index + 1] == 0x0c) {
            ++pointers;
        }
    }
    CHECK(pointers == 2);
    const auto meta = parse_response(span_of(*wire));
    REQUIRE(meta.has_value());
    CHECK(meta->ips == std::vector<std::string>{"1.1.1.1", "2.2.2.2"});
}

TEST_CASE("dns-wire build: edns options round trip and opt is last") {
    auto opt = OptBuilder(1400)
                   .with_do_bit(true)
                   .push_option(EdnsOption::ecs(
                       EcsOption::from_ip(ip::Address{v4(192, 0, 2, 1)}, 24, 0)))
                   .push_option(EdnsOption::ede(EdeOption(15, "blocked by policy")))
                   .push_option(EdnsOption::padding(std::vector<uint8_t>(7, 0)))
                   .push_option(EdnsOption::nsid(Bytes{'s', 'e', 'r', 'v', 'e', 'r', '-', '1'}))
                   .push_option(EdnsOption::cookie(std::vector<uint8_t>(16, 7)))
                   .push_option(EdnsOption::unknown(65001, Bytes{0xaa, 0xbb}));
    opt.ext_rcode = 1;
    opt.z = 0x0123;
    auto builder = reply_builder(query());
    builder.with_opt(opt);
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());
    const auto header = parse_header(span_of(*wire));
    REQUIRE(header.has_value());
    CHECK(header->additional_count == 1);

    const auto info = parse_opt(span_of(*wire));
    REQUIRE(info.has_value());
    CHECK(info->udp_size == 1400);
    CHECK(info->ext_rcode == 1);
    CHECK(info->version == 0);
    CHECK(info->do_bit);
    CHECK(info->z == 0x0123);
    CHECK(info->options == opt.options);
    const Bytes suffix = {0xfd, 0xe9, 0x00, 0x02, 0xaa, 0xbb};
    CHECK(std::equal(suffix.rbegin(), suffix.rend(), wire->rbegin()));
}

TEST_CASE("dns-wire build: padding produces exact multiple and is idempotent") {
    auto builder = reply_builder(query());
    builder.with_opt(OptBuilder(1232));
    auto wire = builder.finish();
    REQUIRE(wire.has_value());
    const size_t unpadded = wire->size();
    CHECK(pad_to_block(*wire, 128));
    CHECK(wire->size() % 128 == 0);
    CHECK(wire->size() > unpadded);
    const auto info = parse_opt(span_of(*wire));
    REQUIRE(info.has_value());
    std::vector<Bytes> paddings;
    for (const auto& option : info->options) {
        if (const auto* padding = std::get_if<PaddingOption>(&option.value());
            padding != nullptr) {
            paddings.push_back(padding->data);
        }
    }
    REQUIRE(paddings.size() == 1);
    CHECK(std::all_of(paddings[0].begin(), paddings[0].end(), [](uint8_t byte) { return byte == 0; }));

    const size_t padded = wire->size();
    CHECK(pad_to_block(*wire, 128));
    CHECK(wire->size() == padded);
    auto no_opt = query();
    CHECK_FALSE(pad_to_block(no_opt, 128));
    CHECK_FALSE(pad_to_block(*wire, 0));
}

TEST_CASE("dns-wire build: truncate sets tc and keeps question and opt when they fit") {
    auto builder = reply_builder(query());
    builder.with_opt(OptBuilder(1232));
    for (int index = 0; index < 20; ++index) {
        builder.push_answer(record("www.example.com.", kTypeA,
                                   RData::a(v4(10, 0, 0, static_cast<uint8_t>(index)))));
    }
    auto wire_opt = builder.finish();
    REQUIRE(wire_opt.has_value());
    auto wire = *wire_opt;
    CHECK(wire.size() > 50);

    CHECK(truncate_udp(wire, 50));
    const auto header = parse_header(span_of(wire));
    REQUIRE(header.has_value());
    CHECK((header->flags & 0x0200) == 0x0200);
    CHECK(header->question_count == 1);
    CHECK(header->answer_count == 0);
    CHECK(header->authority_count == 0);
    CHECK(header->additional_count == 1);
    CHECK(wire.size() <= 50);
    CHECK(parse_opt(span_of(wire)).has_value());
    CHECK(parse_question(span_of(wire), 12, true).has_value());
    CHECK_FALSE(truncate_udp(wire, 512));

    auto builder2 = reply_builder(query());
    builder2.push_answer(record("www.example.com.", kTypeA, RData::a(v4(10, 0, 0, 0))));
    builder2.with_opt(OptBuilder(1232));
    auto without_opt = builder2.finish();
    REQUIRE(without_opt.has_value());
    CHECK(truncate_udp(*without_opt, 40));
    CHECK(without_opt->size() <= 40);
    const auto header2 = parse_header(span_of(*without_opt));
    REQUIRE(header2.has_value());
    CHECK(header2->additional_count == 0);
    CHECK_FALSE(parse_opt(span_of(*without_opt)).has_value());

    auto too_small = wire;
    const auto before = too_small;
    CHECK_FALSE(truncate_udp(too_small, 10));
    CHECK(too_small == before);
}

TEST_CASE("dns-wire build: rdata rtype matches the variant") {
    const ip::V6 localhost{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
    CHECK(RData::a(v4(127, 0, 0, 1)).rtype() == std::optional<uint16_t>(kTypeA));
    CHECK(RData::aaaa(localhost).rtype() == std::optional<uint16_t>(kTypeAaaa));
    CHECK(RData::cname("").rtype() == std::optional<uint16_t>(kTypeCname));
    CHECK(RData::ptr("").rtype() == std::optional<uint16_t>(kTypePtr));
    CHECK(RData::ns("").rtype() == std::optional<uint16_t>(kTypeNs));
    CHECK_FALSE(RData::raw({}).rtype().has_value());
}

TEST_CASE("dns-wire build: encodes plain and root names") {
    Bytes out;
    CHECK(encode_name(out, "example.test."));
    CHECK(out == Bytes{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0});
    Bytes root;
    CHECK(encode_name(root, "."));
    CHECK(root == Bytes{0});
}

TEST_CASE("dns-wire build: rejects names unpack name could not produce") {
    for (const char* name : {"", ".leading.", "double..dot.", "trailing\\", "a\\300.example."}) {
        Bytes out;
        CHECK_FALSE(encode_name(out, name));
        CHECK(out.empty());
    }
}

TEST_CASE("dns-wire build: compression reuses the longest suffix") {
    NameWriter writer;
    Bytes out(12, 0);
    CHECK(writer.write_name(out, "www.example.test."));
    const size_t second = out.size();
    CHECK(writer.write_name(out, "mail.example.test."));
    CHECK(std::equal(out.begin() + static_cast<std::ptrdiff_t>(second),
                     out.begin() + static_cast<std::ptrdiff_t>(second) + 5,
                     Bytes{4, 'm', 'a', 'i', 'l'}.begin()));
    CHECK(out[second + 5] == 0xc0);
    CHECK(out[second + 6] == 0x10);
}

TEST_CASE("dns-wire build: transferred suffix keys keep first offsets and survive clear") {
    NameWriter writer;
    Bytes out(12, 0);
    CHECK(writer.write_name(out, "WWW.Example.Test."));
    CHECK(writer.offsets().at(key_for({"www", "example", "test"})) == 12);
    CHECK(writer.offsets().at(key_for({"example", "test"})) == 16);
    CHECK(writer.offsets().at(key_for({"test"})) == 24);
    const size_t next = out.size();
    CHECK(writer.write_name(out, "mail.example.test."));
    CHECK(Bytes(out.begin() + static_cast<std::ptrdiff_t>(next), out.end()) ==
          Bytes{4, 'm', 'a', 'i', 'l', 0xc0, 0x10});
    CHECK(writer.offsets().at(key_for({"example", "test"})) == 16);
    CHECK(writer.offsets().size() == 4);

    NameWriter cloned = writer;
    CHECK(cloned.offsets() == writer.offsets());
    writer.clear();
    out.clear();
    CHECK(writer.write_name(out, "Example.Test."));
    CHECK(out == Bytes{7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 4, 'T', 'e', 's', 't', 0});
}

TEST_CASE("dns-wire build: offsets beyond the pointer limit are not cached") {
    NameWriter writer;
    Bytes out(0x3fff + 1, 0);
    for (int round = 0; round < 2; ++round) {
        const size_t start = out.size();
        CHECK(writer.write_name(out, "example.test."));
        CHECK(Bytes(out.begin() + static_cast<std::ptrdiff_t>(start), out.end()) ==
              Bytes{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0});
        CHECK(writer.offsets().empty());
    }
}

TEST_CASE("dns-wire build: escaped suffixes still compress case insensitively") {
    NameWriter writer;
    Bytes out;
    CHECK(writer.write_name(out, "a\\.b.example."));
    const size_t start = out.size();
    CHECK(writer.write_name(out, "A\\046B.EXAMPLE."));
    CHECK(Bytes(out.begin() + static_cast<std::ptrdiff_t>(start), out.end()) ==
          Bytes{0xc0, 0x00});
}

TEST_CASE("dns-wire build: full name match is a single pointer") {
    NameWriter writer;
    Bytes out;
    CHECK(writer.write_name(out, "example.test."));
    const size_t second = out.size();
    CHECK(writer.write_name(out, "EXAMPLE.TEST."));
    CHECK(Bytes(out.begin() + static_cast<std::ptrdiff_t>(second), out.end()) ==
          Bytes{0xc0, 0x00});
}
