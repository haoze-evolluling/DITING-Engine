#include <doctest/doctest.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "kernels/name/name.hpp"

using namespace diting::name;

namespace {

std::vector<uint8_t> bytes_of(std::string_view text) {
    return std::vector<uint8_t>(text.begin(), text.end());
}

}  // namespace

TEST_CASE("name server normalization strips decorations") {
    CHECK(clean_server_name(std::string_view("*.Ads.Example.COM.")) == "ads.example.com");
    CHECK(clean_server_name(std::string_view("example.test:443")) == "example.test");
    CHECK(clean_server_name(std::string_view("*.example.test:8443")) == "example.test");
    CHECK(!clean_server_name(std::string_view("a..b")).has_value());
    CHECK(!clean_server_name(std::string_view(".leading")).has_value());
    CHECK(clean_server_name(std::string_view("trailing..")) == "trailing");
    CHECK(!clean_server_name(std::string_view("bad host")).has_value());
    CHECK(!clean_server_name(std::string_view("")).has_value());
}

TEST_CASE("name idn server names become punycode") {
    CHECK(clean_server_name(std::string_view("bücher.example")) == "xn--bcher-kva.example");
    CHECK(clean_server_name(std::string_view("例え.テスト")) == "xn--r8jz45g.xn--zckzah");
    CHECK(clean_server_name(std::string_view("full\uFF11.test")) == "full1.test");
    CHECK(!clean_server_name(std::string_view("not a host")).has_value());
}

TEST_CASE("name label classes mark what a fast scan accepts") {
    CHECK(dns_label_class('a') == 0);
    CHECK(dns_label_class('A') == 1);
    CHECK(dns_label_class('.') == 2);
    CHECK(dns_label_class('*') == 3);
    CHECK(dns_label_class('/') == 4);
    CHECK(dns_label_class(0x80) == 4);
}

TEST_CASE("name punycode encodes idn labels") {
    CHECK(to_punycode_name(std::string_view("bücher.example")) == "xn--bcher-kva.example");
    CHECK(to_punycode_name(std::string_view("例え.テスト")) == "xn--r8jz45g.xn--zckzah");
    CHECK(to_punycode_name(std::string_view("full\uFF11.test")) == "full1.test");
    CHECK(to_punycode_name(std::string_view("a\u3002b")) == "a.b");
    CHECK(to_punycode_name(std::string_view("*.bücher.example")) == "*.xn--bcher-kva.example");
    CHECK(to_punycode_name(std::string_view("Plain.Example.")) == "plain.example");
    CHECK(!to_punycode_name(std::string_view("not a host")).has_value());
    CHECK(!to_punycode_name(std::string_view("")).has_value());
    const auto raw = bytes_of("bücher.example");
    CHECK(to_punycode_name(std::span<const uint8_t>(raw)) == "xn--bcher-kva.example");
}

TEST_CASE("name valid parsed names and ech public names") {
    CHECK(valid_parsed_name("example.com"));
    CHECK(!valid_parsed_name(""));
    CHECK(!valid_parsed_name(".a"));
    CHECK(!valid_parsed_name("a."));
    CHECK(!valid_parsed_name("a..b"));
    CHECK(!valid_parsed_name("A.com"));
    CHECK(!valid_parsed_name(std::string(254, 'a')));
    CHECK(is_ech_public_name("cloudflare-ech.com"));
    CHECK(is_ech_public_name("CloudFlare-ECH.com."));
    CHECK(is_ech_public_name("sub.cloudflare-ech.com"));
    CHECK(!is_ech_public_name("cloudflare-ech.com.evil.com"));
    CHECK(!is_ech_public_name("notcloudflare-ech.com"));
}
