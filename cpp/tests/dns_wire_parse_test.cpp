#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "doctest/doctest.h"
#include "kernels/dns_wire/build_internal.hpp"
#include "kernels/dns_wire/dns_wire.hpp"

using namespace diting;
using namespace diting::dns_wire;

namespace {

using Bytes = std::vector<uint8_t>;

std::span<const uint8_t> span_of(const Bytes& data) {
    return {data.data(), data.size()};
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

ResourceRecord rr(std::string_view name, uint16_t rtype, RData rdata) {
    return ResourceRecord(std::string(name), rtype, kClassIn, 60, std::move(rdata));
}

Bytes query_wire() {
    MessageBuilder builder = MessageBuilder::query("www.example.com.", kTypeA, kClassIn);
    builder.set_id(0x1234);
    auto wire = builder.finish();
    REQUIRE(wire.has_value());
    return *wire;
}

MessageBuilder reply_builder() {
    auto builder = MessageBuilder::reply_to(span_of(query_wire()));
    REQUIRE(builder.has_value());
    return *builder;
}

size_t wire_len(const ParsedMessage& parsed, bool add, bool auth, bool ans) {
    ParsedMessage copy = parsed;
    if (!add) {
        copy.additionals.clear();
    }
    if (!auth) {
        copy.authorities.clear();
    }
    if (!ans) {
        copy.answers.clear();
    }
    const auto wire = copy.to_wire();
    REQUIRE(wire.has_value());
    return wire->size();
}

ip::V4 v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ip::V4{{a, b, c, d}};
}

ip::V6 v6_from_text(std::string_view text) {
    auto parsed = ip::parse_v6(text);
    REQUIRE(parsed.has_value());
    return *parsed;
}

}  // namespace

TEST_CASE("dns-wire parse: full message round trip") {
    auto opt = OptBuilder(1232)
                   .with_do_bit(true)
                   .push_option(EdnsOption::ede(EdeOption(15, "blocked by policy")))
                   .push_option(EdnsOption::ecs(
                       EcsOption::from_ip(ip::Address{v4(192, 0, 2, 33)}, 24, 0)));
    SvcbRData https_data(1, "alt.example.net.");
    https_data.push(*SvcParam::alpn({"h2", "h3"})).push(SvcParam(kSvcbKeyEch, Bytes{0xaa, 0xbb}));

    auto builder = reply_builder();
    builder.set_authoritative(true);
    builder.set_recursion_available(true);
    builder.push_answer(rr("www.example.com.", kTypeA, RData::a(v4(192, 0, 2, 1))));
    builder.push_answer(rr("www.example.com.", kTypeAaaa, RData::aaaa(v6_from_text("2001:db8::1"))));
    builder.push_answer(rr("www.example.com.", kTypeCname, RData::cname("target.example.net.")));
    builder.push_answer(rr("www.example.com.", kTypeTxt, RData::txt({"hello", "world"})));
    builder.push_answer(rr("www.example.com.", kTypeSoa,
                           RData(SoaData{"ns1.example.com.", "hostmaster.example.com.", 2024010101,
                                         7200, 3600, 1209600, 300})));
    builder.push_answer(rr("www.example.com.", kTypeMx, RData(MxData{10, "mail.example.com."})));
    builder.push_answer(rr("_sip._udp.example.com.", kTypeSrv,
                           RData(SrvData{1, 2, 5060, "sip.example.com."})));
    builder.push_answer(rr("www.example.com.", kTypeHttps, RData(HttpsData{https_data})));
    builder.push_answer(rr("www.example.com.", kTypeCaa,
                           RData(CaaData{0, "issue", Bytes{'l', 'e', 't', 's', 'e', 'n', 'c', 'r',
                                                           'y', 'p', 't', '.', 'o', 'r', 'g'}})));
    builder.with_opt(opt);
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());

    const auto parsed_opt = ParsedMessage::parse(span_of(*wire));
    REQUIRE(parsed_opt.has_value());
    const auto& parsed = *parsed_opt;
    CHECK(parsed.id == 0x1234);
    CHECK(parsed.is_response());
    REQUIRE(parsed.question() != nullptr);
    CHECK(parsed.question()->name == "www.example.com.");
    CHECK(parsed.answers.size() == 9);
    CHECK(parsed.authorities.empty());
    CHECK(parsed.additionals.empty());
    REQUIRE(parsed.opt.has_value());
    CHECK(parsed.opt->udp_size == 1232);

    CHECK(parsed.answers[0].rdata == RData::a(v4(192, 0, 2, 1)));
    CHECK(parsed.answers[1].rdata == RData::aaaa(v6_from_text("2001:db8::1")));
    CHECK(parsed.answers[2].rdata == RData::cname("target.example.net."));
    CHECK(parsed.answers[3].rdata == RData::txt({"hello", "world"}));
    CHECK(parsed.answers[4].rdata ==
          RData(SoaData{"ns1.example.com.", "hostmaster.example.com.", 2024010101, 7200, 3600,
                        1209600, 300}));
    CHECK(parsed.answers[5].rdata == RData(MxData{10, "mail.example.com."}));
    CHECK(parsed.answers[6].rdata == RData(SrvData{1, 2, 5060, "sip.example.com."}));
    const auto* https = std::get_if<HttpsData>(&parsed.answers[7].rdata.value());
    REQUIRE(https != nullptr);
    CHECK(https->data.priority == 1);
    CHECK(https->data.target == "alt.example.net.");
    CHECK(https->data.params.size() == 2);
    CHECK(https->data.params[0] == *SvcParam::alpn({"h2", "h3"}));
    CHECK(https->data.params[1] == SvcParam(kSvcbKeyEch, Bytes{0xaa, 0xbb}));
    CHECK(parsed.answers[8].rdata ==
          RData(CaaData{0, "issue", Bytes{'l', 'e', 't', 's', 'e', 'n', 'c', 'r', 'y', 'p', 't',
                                          '.', 'o', 'r', 'g'}}));

    const auto& parsed_edns = *parsed.opt;
    CHECK(parsed_edns.do_bit);
    CHECK(parsed_edns.version == 0);
    CHECK(parsed_edns.z == 0);
    CHECK(parsed_edns.ext_rcode == 0);
    CHECK(parsed_edns.options.size() == 2);
    CHECK(parsed_edns.options[0] == EdnsOption::ede(EdeOption(15, "blocked by policy")));
    CHECK(parsed_edns.options[1] ==
          EdnsOption::ecs(EcsOption(1, 24, 0, Bytes{192, 0, 2})));

    const auto wire2 = parsed.to_wire();
    REQUIRE(wire2.has_value());
    const auto again = ParsedMessage::parse(span_of(*wire2));
    REQUIRE(again.has_value());
    CHECK(*again == parsed);
    const auto wire3 = again->to_wire();
    REQUIRE(wire3.has_value());
    CHECK(*wire3 == *wire2);
}

TEST_CASE("dns-wire parse: compressed owner names round trip") {
    auto builder = reply_builder();
    builder.push_answer(rr("www.example.com.", kTypeA, RData::a(v4(1, 1, 1, 1))));
    builder.push_answer(
        rr("mail.example.com.", kTypeAaaa, RData::aaaa(v6_from_text("::1"))));
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());

    const auto parsed = ParsedMessage::parse(span_of(*wire));
    REQUIRE(parsed.has_value());
    CHECK(parsed->answers[0].name == "www.example.com.");
    CHECK(parsed->answers[1].name == "mail.example.com.");
    CHECK(std::find(wire->begin(), wire->end(), 0xc0) != wire->end());

    const auto wire2 = parsed->to_wire();
    REQUIRE(wire2.has_value());
    const auto again = ParsedMessage::parse(span_of(*wire2));
    REQUIRE(again.has_value());
    CHECK(again->answers[0].name == "www.example.com.");
    CHECK(again->answers[1].name == "mail.example.com.");
    const auto wire3 = again->to_wire();
    REQUIRE(wire3.has_value());
    CHECK(*wire3 == *wire2);
}

TEST_CASE("dns-wire parse: malformed messages are rejected") {
    CHECK_FALSE(ParsedMessage::parse({}).has_value());
    const Bytes short_wire(11, 0);
    CHECK_FALSE(ParsedMessage::parse(span_of(short_wire)).has_value());

    const auto query = query_wire();
    CHECK_FALSE(ParsedMessage::parse(span_of(query).first(query.size() - 1)).has_value());

    auto pointer_loop = Bytes(12, 0);
    pointer_loop[4] = 0;
    pointer_loop[5] = 1;
    append(pointer_loop, Bytes{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01});
    CHECK_FALSE(ParsedMessage::parse(span_of(pointer_loop)).has_value());

    auto truncated_rdata = Bytes(12, 0);
    truncated_rdata[6] = 0;
    truncated_rdata[7] = 1;
    truncated_rdata.push_back(0);
    append_u16(truncated_rdata, kTypeCname);
    append_u16(truncated_rdata, kClassIn);
    append_u32(truncated_rdata, 0);
    append_u16(truncated_rdata, 1);
    truncated_rdata.push_back(0x03);
    CHECK_FALSE(ParsedMessage::parse(span_of(truncated_rdata)).has_value());

    auto past_end = Bytes(12, 0);
    past_end[6] = 0;
    past_end[7] = 1;
    past_end.push_back(0);
    append_u16(past_end, kTypeA);
    append_u16(past_end, kClassIn);
    append_u32(past_end, 0);
    append_u16(past_end, 4);
    CHECK_FALSE(ParsedMessage::parse(span_of(past_end)).has_value());

    auto two_questions = query;
    two_questions[4] = 0;
    two_questions[5] = 2;
    CHECK_FALSE(ParsedMessage::parse(span_of(two_questions)).has_value());

    auto phantom_answer = query;
    phantom_answer[6] = 0;
    phantom_answer[7] = 1;
    CHECK_FALSE(ParsedMessage::parse(span_of(phantom_answer)).has_value());
}

TEST_CASE("dns-wire parse: forged counts do not inflate section capacities") {
    auto wire = Bytes(12, 0);
    for (size_t offset : {size_t{4}, size_t{6}, size_t{8}, size_t{10}}) {
        wire[offset] = 0xff;
        wire[offset + 1] = 0xff;
    }
    const auto header = parse_header(span_of(wire));
    REQUIRE(header.has_value());
    const size_t remaining = wire.size() - 12;
    CHECK(section_capacity(header->question_count, remaining, kMinQuestionWireLen) == 0);
    CHECK(section_capacity(header->answer_count, remaining, kMinRecordWireLen) == 0);
    CHECK(section_capacity(header->authority_count, remaining, kMinRecordWireLen) == 0);
    CHECK(section_capacity(header->additional_count, remaining, kMinRecordWireLen) == 0);
    CHECK_FALSE(ParsedMessage::parse(span_of(wire)).has_value());
}

TEST_CASE("dns-wire parse: multi question and multi record messages parse") {
    const std::vector<Question> questions = {
        Question{"first.example.", kTypeA, kClassIn},
        Question{"second.example.", kTypeAaaa, kClassIn},
    };
    const std::vector<ResourceRecord> answers = {
        rr("first.example.", kTypeA, RData::a(v4(192, 0, 2, 1))),
        rr("second.example.", kTypeAaaa, RData::aaaa(v6_from_text("::1"))),
    };
    const std::vector<ResourceRecord> authorities = {
        rr("example.", kTypeNs, RData::ns("ns1.example.")),
    };
    const std::vector<ResourceRecord> additionals = {
        rr("ns1.example.", kTypeA, RData::a(v4(192, 0, 2, 53))),
    };
    detail::MessageSections sections;
    sections.id = 0x2468;
    sections.flags = 0x8180;
    sections.questions = questions;
    sections.answers = answers;
    sections.authorities = authorities;
    sections.additionals = additionals;
    const auto wire = detail::encode_message(sections);
    REQUIRE(wire.has_value());

    const auto parsed = ParsedMessage::parse(span_of(*wire));
    REQUIRE(parsed.has_value());
    CHECK(parsed->id == 0x2468);
    CHECK(parsed->questions == questions);
    CHECK(parsed->answers == answers);
    CHECK(parsed->authorities == authorities);
    CHECK(parsed->additionals == additionals);
    const auto reencoded = parsed->to_wire();
    REQUIRE(reencoded.has_value());
    const auto again = ParsedMessage::parse(span_of(*reencoded));
    REQUIRE(again.has_value());
    CHECK(*again == *parsed);
}

TEST_CASE("dns-wire parse: record helpers and edns mutation") {
    auto builder = reply_builder();
    builder.push_answer(rr("www.example.com.", kTypeA, RData::a(v4(203, 0, 113, 9))));
    builder.push_answer(rr("www.example.com.", kTypeAaaa, RData::aaaa(v6_from_text("::1"))));
    builder.push_answer(rr("www.example.com.", kTypeCname, RData::cname("target.example.")));
    builder.with_opt(OptBuilder(1232)
                         .push_option(EdnsOption::ede(EdeOption(1, "one")))
                         .push_option(EdnsOption::ecs(
                             EcsOption(1, 24, 0, Bytes{198, 51, 100}))));
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());

    auto parsed = ParsedMessage::parse(span_of(*wire));
    REQUIRE(parsed.has_value());
    const auto addrs = parsed->answer_addrs();
    REQUIRE(addrs.size() == 2);
    CHECK(std::get<ip::V4>(addrs[0]).octets == std::array<uint8_t, 4>{203, 0, 113, 9});
    CHECK(std::get<ip::V6>(addrs[1]).octets ==
          std::array<uint8_t, 16>{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    CHECK(parsed->answer_cnames() == std::vector<std::string>{"target.example."});

    CHECK(parsed->opt_options().size() == 2);
    CHECK(parsed->remove_opt_option(kOptionEde));
    const auto options = parsed->opt_options();
    REQUIRE(options.size() == 1);
    CHECK(options[0] == EdnsOption::ecs(EcsOption(1, 24, 0, Bytes{198, 51, 100})));
    CHECK_FALSE(parsed->remove_opt_option(kOptionEde));
    CHECK_FALSE(parsed->remove_opt_option(65000));

    parsed->push_opt_option(EdnsOption::ede(EdeOption(2, "two")));
    CHECK(parsed->opt_options().size() == 2);
    CHECK(parsed->opt_options()[1] == EdnsOption::ede(EdeOption(2, "two")));

    auto taken = parsed->take_opt();
    REQUIRE(taken.has_value());
    CHECK(taken->options.size() == 2);
    CHECK_FALSE(parsed->opt.has_value());
    CHECK(parsed->opt_options().empty());

    auto plain_builder = reply_builder();
    plain_builder.push_answer(rr("www.example.com.", kTypeA, RData::a(v4(192, 0, 2, 7))));
    const auto plain_wire = plain_builder.finish();
    REQUIRE(plain_wire.has_value());
    auto plain = ParsedMessage::parse(span_of(*plain_wire));
    REQUIRE(plain.has_value());
    CHECK_FALSE(plain->opt.has_value());
    plain->push_opt_option(EdnsOption::nsid(Bytes{'s', 'e', 'r', 'v', 'e', 'r', '-', '1'}));
    REQUIRE(plain->opt.has_value());
    CHECK(plain->opt->udp_size == 1232);
    REQUIRE(plain->opt_options().size() == 1);
    CHECK(plain->opt_options()[0] ==
          EdnsOption::nsid(Bytes{'s', 'e', 'r', 'v', 'e', 'r', '-', '1'}));
}

TEST_CASE("dns-wire parse: truncate drops sections in order and sets tc") {
    auto builder = reply_builder();
    builder.push_answer(rr("www.example.com.", kTypeA, RData::a(v4(192, 0, 2, 1))));
    builder.push_authority(rr("example.com.", kTypeNs, RData::ns("ns1.example.com.")));
    builder.push_additional(rr("ns1.example.com.", kTypeA, RData::a(v4(192, 0, 2, 53))));
    builder.push_additional(rr("ns2.example.com.", kTypeA, RData::a(v4(192, 0, 2, 54))));
    builder.with_opt(OptBuilder(1232));
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());

    const auto parsed = ParsedMessage::parse(span_of(*wire));
    REQUIRE(parsed.has_value());
    CHECK(parsed->answers.size() == 1);
    CHECK(parsed->authorities.size() == 1);
    CHECK(parsed->additionals.size() == 2);
    CHECK(parsed->opt.has_value());

    const size_t full = wire_len(*parsed, true, true, true);
    auto untouched = *parsed;
    CHECK_FALSE(untouched.truncate_to(full));
    CHECK((untouched.flags & 0x0200) == 0);

    const size_t max_no_add = wire_len(*parsed, false, true, true);
    auto no_add = *parsed;
    CHECK(no_add.truncate_to(max_no_add));
    CHECK(no_add.additionals.empty());
    CHECK(no_add.authorities.size() == 1);
    CHECK(no_add.answers.size() == 1);
    CHECK((no_add.flags & 0x0200) != 0);
    CHECK(no_add.opt.has_value());
    const auto no_add_wire = no_add.to_wire();
    REQUIRE(no_add_wire.has_value());
    CHECK(no_add_wire->size() <= max_no_add);

    const size_t max_no_auth = wire_len(*parsed, false, false, true);
    auto no_auth = *parsed;
    CHECK(no_auth.truncate_to(max_no_auth));
    CHECK(no_auth.additionals.empty());
    CHECK(no_auth.authorities.empty());
    CHECK(no_auth.answers.size() == 1);

    const size_t max_no_answers = wire_len(*parsed, false, false, false);
    auto bare = *parsed;
    CHECK(bare.truncate_to(max_no_answers));
    CHECK(bare.answers.empty());
    CHECK(bare.authorities.empty());
    CHECK(bare.additionals.empty());
    CHECK(bare.questions.size() == 1);
    CHECK(bare.opt.has_value());
    const auto bare_wire = bare.to_wire();
    REQUIRE(bare_wire.has_value());
    CHECK(bare_wire->size() <= max_no_answers);

    auto too_small = *parsed;
    CHECK_FALSE(too_small.truncate_to(12));
}

TEST_CASE("dns-wire parse: unknown rdata survives as raw") {
    const Bytes raw = {0xde, 0xad, 0xbe, 0xef};
    auto builder = reply_builder();
    builder.push_answer(rr("www.example.com.", 0xff00, RData::raw(raw)));
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());

    const auto parsed = ParsedMessage::parse(span_of(*wire));
    REQUIRE(parsed.has_value());
    CHECK(parsed->answers[0].rtype == 0xff00);
    CHECK(parsed->answers[0].rdata == RData::raw(raw));

    const auto wire2 = parsed->to_wire();
    REQUIRE(wire2.has_value());
    const auto again = ParsedMessage::parse(span_of(*wire2));
    REQUIRE(again.has_value());
    CHECK(again->answers[0].rdata == RData::raw(raw));
    const auto wire3 = again->to_wire();
    REQUIRE(wire3.has_value());
    CHECK(*wire3 == *wire2);
}

TEST_CASE("dns-wire parse: stripping ipv6 hints keeps other svcb params") {
    SvcbRData svcb(1, ".");
    svcb.push(*SvcParam::alpn({"h2"}));
    const std::array<ip::V6, 1> addresses = {v6_from_text("2001:db8::1")};
    svcb.push(SvcParam::ipv6hint(addresses));
    auto builder = reply_builder();
    builder.push_answer(rr("www.example.com.", kTypeHttps, RData(HttpsData{svcb})));
    const auto wire = builder.finish();
    REQUIRE(wire.has_value());
    auto parsed = ParsedMessage::parse(span_of(*wire));
    REQUIRE(parsed.has_value());

    CHECK(parsed->strip_ipv6_hints());
    const auto* https = std::get_if<HttpsData>(&parsed->answers[0].rdata.value());
    REQUIRE(https != nullptr);
    CHECK(https->data.params.size() == 1);
    CHECK(https->data.params[0].key == kSvcbKeyAlpn);
    CHECK_FALSE(parsed->strip_ipv6_hints());
}

TEST_CASE("dns-wire parse: caa tags must be ascii alphanumeric and non empty") {
    auto valid_builder = reply_builder();
    valid_builder.push_answer(rr("www.example.com.", kTypeCaa,
                                 RData(CaaData{0, "issue", Bytes{'l', 'e', 't', 's'}})));
    const auto valid_wire = valid_builder.finish();
    REQUIRE(valid_wire.has_value());
    const auto parsed = ParsedMessage::parse(span_of(*valid_wire));
    REQUIRE(parsed.has_value());
    const auto* caa = std::get_if<CaaData>(&parsed->answers[0].rdata.value());
    REQUIRE(caa != nullptr);
    CHECK(caa->tag == "issue");

    for (const std::string& tag : {std::string(""), std::string("is-sue"), std::string("is_sue"),
                                   std::string("iss\xc3\xa9")}) {
        auto builder = reply_builder();
        builder.push_answer(rr("www.example.com.", kTypeCaa, RData(CaaData{0, tag, {}})));
        const auto wire = builder.finish();
        REQUIRE(wire.has_value());
        CHECK_FALSE(ParsedMessage::parse(span_of(*wire)).has_value());
    }
}

TEST_CASE("dns-wire parse: svc params must be in strictly increasing key order") {
    const Bytes valid = {0, 1, 0, 0, 0, 5, 0, 0};
    const auto params = decode_svc_params(span_of(valid));
    REQUIRE(params.has_value());
    CHECK(params->size() == 2);
    CHECK((*params)[0].key == 1);
    CHECK((*params)[1].key == 5);
    const Bytes duplicate = {0, 1, 0, 0, 0, 1, 0, 0};
    CHECK_FALSE(decode_svc_params(span_of(duplicate)).has_value());
    const Bytes unordered = {0, 5, 0, 0, 0, 1, 0, 0};
    CHECK_FALSE(decode_svc_params(span_of(unordered)).has_value());
}

TEST_CASE("dns-wire parse: svcb target names must not be compressed") {
    const auto query = query_wire();
    auto compressed_builder = reply_builder();
    compressed_builder.push_answer(rr("www.example.com.", kTypeHttps, RData::raw({0, 1, 0xc0, 0x0c})));
    const auto compressed = compressed_builder.finish();
    REQUIRE(compressed.has_value());
    CHECK_FALSE(ParsedMessage::parse(span_of(*compressed)).has_value());

    auto two_bytes_builder = reply_builder();
    two_bytes_builder.push_answer(rr("www.example.com.", kTypeHttps, RData::raw({0, 1})));
    const auto two_bytes = two_bytes_builder.finish();
    REQUIRE(two_bytes.has_value());
    CHECK_FALSE(ParsedMessage::parse(span_of(*two_bytes)).has_value());

    auto root_builder = reply_builder();
    root_builder.push_answer(rr("www.example.com.", kTypeHttps, RData::raw({0, 1, 0})));
    const auto root_target = root_builder.finish();
    REQUIRE(root_target.has_value());
    CHECK(ParsedMessage::parse(span_of(*root_target)).has_value());
    (void)query;
}

TEST_CASE("dns-wire parse: extended rcode is split across header and opt") {
    const auto wire = reply_builder().finish();
    REQUIRE(wire.has_value());
    auto parsed = ParsedMessage::parse(span_of(*wire));
    REQUIRE(parsed.has_value());

    parsed->set_rcode(3);
    CHECK(parsed->rcode() == 3);
    CHECK_FALSE(parsed->opt.has_value());

    parsed->set_rcode(0x20);
    CHECK((parsed->flags & 0x000f) == 0);
    REQUIRE(parsed->opt.has_value());
    CHECK(parsed->opt->ext_rcode == 2);
    CHECK(parsed->rcode() == 0x20);

    const auto encoded = parsed->to_wire();
    REQUIRE(encoded.has_value());
    const auto again = ParsedMessage::parse(span_of(*encoded));
    REQUIRE(again.has_value());
    CHECK(again->rcode() == 0x20);

    parsed->set_rcode(2);
    CHECK(parsed->rcode() == 2);
    REQUIRE(parsed->opt.has_value());
    CHECK(parsed->opt->ext_rcode == 0);
}
