#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "common/ip_address.hpp"

namespace diting::dns_wire {

inline constexpr size_t kRecordHeaderLen = 10;
inline constexpr int32_t kMaxNameWireOctets = 255;
inline constexpr size_t kMaxKeyLen = 256 + 12;
inline constexpr size_t kMinQuestionWireLen = 1 + 4;
inline constexpr size_t kMinRecordWireLen = 1 + kRecordHeaderLen;

inline constexpr uint16_t kTypeA = 1;
inline constexpr uint16_t kTypeNs = 2;
inline constexpr uint16_t kTypeCname = 5;
inline constexpr uint16_t kTypeSoa = 6;
inline constexpr uint16_t kTypePtr = 12;
inline constexpr uint16_t kTypeHinfo = 13;
inline constexpr uint16_t kTypeMx = 15;
inline constexpr uint16_t kTypeTxt = 16;
inline constexpr uint16_t kTypeAaaa = 28;
inline constexpr uint16_t kTypeSrv = 33;
inline constexpr uint16_t kTypeNaptr = 35;
inline constexpr uint16_t kTypeOpt = 41;
inline constexpr uint16_t kTypeSvcb = 64;
inline constexpr uint16_t kTypeHttps = 65;
inline constexpr uint16_t kTypeAny = 255;
inline constexpr uint16_t kTypeCaa = 257;
inline constexpr uint16_t kClassIn = 1;

inline constexpr uint16_t kOptionNsid = 3;
inline constexpr uint16_t kOptionEcs = 8;
inline constexpr uint16_t kOptionCookie = 10;
inline constexpr uint16_t kOptionPadding = 12;
inline constexpr uint16_t kOptionEde = 15;

inline constexpr uint16_t kSvcbKeyAlpn = 1;
inline constexpr uint16_t kSvcbKeyNoDefaultAlpn = 2;
inline constexpr uint16_t kSvcbKeyPort = 3;
inline constexpr uint16_t kSvcbKeyIpv4Hint = 4;
inline constexpr uint16_t kSvcbKeyEch = 5;
inline constexpr uint16_t kSvcbKeyIpv6Hint = 6;
inline constexpr uint16_t kSvcbKeyDohpath = 7;

// ---------------------------------------------------------------------
// bits

struct RecordHeader {
    uint16_t rrtype = 0;
    uint16_t class_ = 0;
    uint32_t ttl = 0;
    size_t rd_length = 0;

    bool operator==(const RecordHeader&) const = default;
};

std::optional<uint16_t> read_u16(std::span<const uint8_t> wire, size_t offset);
std::optional<uint32_t> read_u32(std::span<const uint8_t> wire, size_t offset);
std::optional<RecordHeader> read_record_header(std::span<const uint8_t> wire, size_t offset);

// ---------------------------------------------------------------------
// name

std::optional<std::pair<std::string, size_t>> read_name(std::span<const uint8_t> wire, size_t start,
                                                        size_t limit);
std::optional<std::pair<std::string, size_t>> unpack_name(std::span<const uint8_t> wire,
                                                          size_t start, size_t limit);
std::optional<std::pair<std::string, size_t>> unpack_name_uncompressed(
    std::span<const uint8_t> wire, size_t start, size_t limit);
std::optional<size_t> skip_name(std::span<const uint8_t> wire, size_t start, size_t limit);
std::optional<size_t> scan_name_wire(std::span<const uint8_t> wire, size_t start);
bool pack_name(std::string_view name, std::vector<uint8_t>& out);

// ---------------------------------------------------------------------
// message and records

size_t section_capacity(uint16_t count, size_t remaining, size_t min_element_len);

struct MessageHeader {
    uint16_t id = 0;
    uint16_t flags = 0;
    uint16_t question_count = 0;
    uint16_t answer_count = 0;
    uint16_t authority_count = 0;
    uint16_t additional_count = 0;

    bool is_response() const noexcept { return (flags & 0x8000) != 0; }
    bool operator==(const MessageHeader&) const = default;
};

struct Question {
    std::string name;
    uint16_t qtype = 0;
    uint16_t qclass = 0;

    bool operator==(const Question&) const = default;
};

std::optional<MessageHeader> parse_header(std::span<const uint8_t> wire);
std::optional<std::pair<Question, size_t>> parse_question(std::span<const uint8_t> wire,
                                                          size_t offset, bool strict);

struct Record {
    std::string name;
    uint16_t rrtype = 0;
    uint16_t class_ = 0;
    uint32_t ttl = 0;
    std::vector<uint8_t> rdata;

    bool operator==(const Record&) const = default;
};

std::optional<std::vector<Record>> parse_answer_records(std::span<const uint8_t> wire);

// ---------------------------------------------------------------------
// response and chain

enum class ChainKind {
    Cname,
    Svcb,
};

std::string_view chain_kind_as_str(ChainKind kind) noexcept;
uint8_t chain_kind_code(ChainKind kind) noexcept;
std::optional<ChainKind> chain_kind_from_code(uint8_t code) noexcept;

struct ChainTarget {
    std::string domain;
    ChainKind kind = ChainKind::Cname;

    bool operator==(const ChainTarget&) const = default;
};

struct ResponseMeta {
    bool truncated = false;
    uint8_t rcode = 0;
    uint16_t answer_count = 0;
    std::optional<uint32_t> min_ttl;
    std::optional<uint32_t> negative_ttl;
    std::vector<uint16_t> answer_ttl_offsets;
    std::vector<uint16_t> authority_ttl_offsets;
    std::vector<ChainTarget> chain_targets;
    std::vector<std::string> ips;
    std::string resolved_ips;
    bool blocked = false;
    bool has_ipv6_hints = false;

    bool operator==(const ResponseMeta&) const = default;
};

std::optional<ResponseMeta> parse_response(std::span<const uint8_t> wire);
std::optional<std::vector<uint8_t>> patch_response(std::span<const uint8_t> wire,
                                                   std::span<const uint16_t> offsets,
                                                   uint16_t query_id, uint32_t ttl);
bool patch_response_into(std::span<const uint8_t> wire, std::span<const uint16_t> offsets,
                         uint16_t query_id, uint32_t ttl, std::span<uint8_t> out);
std::string format_ipv4(std::span<const uint8_t> bytes);
std::string format_ipv6(std::span<const uint8_t> bytes);

struct AliasTarget {
    std::string owner;
    std::string name;
    ChainKind kind = ChainKind::Cname;
    bool dname = false;

    bool operator==(const AliasTarget&) const = default;
};

std::vector<ChainTarget> reachable_targets(std::span<const std::string> qnames,
                                           std::span<const AliasTarget> targets);
std::vector<std::string> reachable_names(std::span<const std::string> qnames,
                                         std::span<const AliasTarget> targets);

struct ResponseChain {
    std::vector<std::string> qnames;
    std::vector<uint16_t> qtypes;
    std::vector<ChainTarget> targets;
    std::vector<std::string> addrs;
    bool complete = false;

    bool operator==(const ResponseChain&) const = default;
};

std::optional<ResponseChain> response_chain(std::span<const uint8_t> wire);
std::vector<std::string> ech_public_names(std::span<const uint8_t> value);

// ---------------------------------------------------------------------
// key

struct QuestionKey {
    std::vector<uint8_t> key;
    size_t name_len = 0;
    uint16_t qtype = 0;
    uint16_t qclass = 0;

    bool operator==(const QuestionKey&) const = default;
};

struct KeyParts {
    size_t key_len = 0;
    size_t name_len = 0;
    uint16_t qtype = 0;
    uint16_t qclass = 0;

    bool operator==(const KeyParts&) const = default;
};

std::optional<KeyParts> write_question_key(std::span<const uint8_t> wire, std::span<uint8_t> out);
std::optional<QuestionKey> question_key(std::span<const uint8_t> wire);

// ---------------------------------------------------------------------
// build: name writer

class NameWriter {
public:
    NameWriter() = default;

    void clear() { offsets_.clear(); }
    bool write_name(std::vector<uint8_t>& out, std::string_view name);
    const std::map<std::string, uint16_t>& offsets() const noexcept { return offsets_; }

private:
    std::map<std::string, uint16_t> offsets_;
};

bool encode_name(std::vector<uint8_t>& out, std::string_view name);

// ---------------------------------------------------------------------
// build: rdata

struct SvcParam {
    uint16_t key = 0;
    std::vector<uint8_t> value;

    SvcParam() = default;
    SvcParam(uint16_t key_value, std::vector<uint8_t> param_value)
        : key(key_value), value(std::move(param_value)) {}

    static std::optional<SvcParam> alpn(std::span<const std::string_view> protocols);
    static std::optional<SvcParam> alpn(std::initializer_list<std::string_view> protocols);
    static SvcParam no_default_alpn();
    static SvcParam port(uint16_t port);
    static SvcParam ipv4hint(std::span<const ip::V4> addresses);
    static SvcParam ipv6hint(std::span<const ip::V6> addresses);
    static SvcParam dohpath(std::string_view path);

    bool operator==(const SvcParam&) const = default;
};

struct SvcbRData {
    uint16_t priority = 0;
    std::string target;
    std::vector<SvcParam> params;

    SvcbRData() = default;
    SvcbRData(uint16_t priority_value, std::string target_value)
        : priority(priority_value), target(std::move(target_value)) {}

    SvcbRData& push(SvcParam param) {
        params.push_back(std::move(param));
        return *this;
    }

    bool operator==(const SvcbRData&) const = default;
};

struct AData {
    ip::V4 address;
    bool operator==(const AData&) const = default;
};
struct AaaaData {
    ip::V6 address;
    bool operator==(const AaaaData&) const = default;
};
struct CnameData {
    std::string target;
    bool operator==(const CnameData&) const = default;
};
struct PtrData {
    std::string target;
    bool operator==(const PtrData&) const = default;
};
struct NsData {
    std::string target;
    bool operator==(const NsData&) const = default;
};
struct SoaData {
    std::string mname;
    std::string rname;
    uint32_t serial = 0;
    uint32_t refresh = 0;
    uint32_t retry = 0;
    uint32_t expire = 0;
    uint32_t minimum = 0;
    bool operator==(const SoaData&) const = default;
};
struct MxData {
    uint16_t preference = 0;
    std::string exchange;
    bool operator==(const MxData&) const = default;
};
struct TxtData {
    std::vector<std::vector<uint8_t>> strings;
    bool operator==(const TxtData&) const = default;
};
struct SrvData {
    uint16_t priority = 0;
    uint16_t weight = 0;
    uint16_t port = 0;
    std::string target;
    bool operator==(const SrvData&) const = default;
};
struct HttpsData {
    SvcbRData data;
    bool operator==(const HttpsData&) const = default;
};
struct SvcbData {
    SvcbRData data;
    bool operator==(const SvcbData&) const = default;
};
struct HinfoData {
    std::string cpu;
    std::string os;
    bool operator==(const HinfoData&) const = default;
};
struct CaaData {
    uint8_t flags = 0;
    std::string tag;
    std::vector<uint8_t> value;
    bool operator==(const CaaData&) const = default;
};
struct NaptrData {
    uint16_t order = 0;
    uint16_t preference = 0;
    std::string flags;
    std::string services;
    std::string regexp;
    std::string replacement;
    bool operator==(const NaptrData&) const = default;
};
struct RawData {
    std::vector<uint8_t> bytes;
    bool operator==(const RawData&) const = default;
};

class RData {
public:
    using Variant = std::variant<AData, AaaaData, CnameData, PtrData, NsData, SoaData, MxData,
                                 TxtData, SrvData, HttpsData, SvcbData, HinfoData, CaaData,
                                 NaptrData, RawData>;

    RData() = default;
    template <typename T>
    RData(T value) : value_(std::move(value)) {}

    static RData a(ip::V4 address) { return RData(AData{address}); }
    static RData aaaa(ip::V6 address) { return RData(AaaaData{address}); }
    static RData cname(std::string target) { return RData(CnameData{std::move(target)}); }
    static RData ptr(std::string target) { return RData(PtrData{std::move(target)}); }
    static RData ns(std::string target) { return RData(NsData{std::move(target)}); }
    static RData txt(std::vector<std::vector<uint8_t>> strings) {
        return RData(TxtData{std::move(strings)});
    }
    static RData txt(std::initializer_list<std::string_view> values);
    static RData raw(std::vector<uint8_t> bytes) { return RData(RawData{std::move(bytes)}); }

    const Variant& value() const noexcept { return value_; }
    Variant& value() noexcept { return value_; }

    std::optional<uint16_t> rtype() const noexcept;
    bool encode(NameWriter& names, std::vector<uint8_t>& out) const;

    bool operator==(const RData&) const = default;

private:
    Variant value_;
};

// ---------------------------------------------------------------------
// build: edns

struct EcsOption {
    uint16_t family = 0;
    uint8_t source_prefix = 0;
    uint8_t scope_prefix = 0;
    std::vector<uint8_t> address;

    EcsOption() = default;
    EcsOption(uint16_t family_value, uint8_t source_value, uint8_t scope_value,
              std::vector<uint8_t> address_value)
        : family(family_value),
          source_prefix(source_value),
          scope_prefix(scope_value),
          address(std::move(address_value)) {}

    static EcsOption from_ip(const ip::Address& address, uint8_t source_prefix,
                             uint8_t scope_prefix);

    bool operator==(const EcsOption&) const = default;
};

struct EdeOption {
    uint16_t code = 0;
    std::string text;

    EdeOption() = default;
    EdeOption(uint16_t code_value, std::string text_value)
        : code(code_value), text(std::move(text_value)) {}

    bool operator==(const EdeOption&) const = default;
};

struct PaddingOption {
    std::vector<uint8_t> data;
    bool operator==(const PaddingOption&) const = default;
};
struct NsidOption {
    std::vector<uint8_t> data;
    bool operator==(const NsidOption&) const = default;
};
struct CookieOption {
    std::vector<uint8_t> data;
    bool operator==(const CookieOption&) const = default;
};
struct UnknownOption {
    uint16_t code = 0;
    std::vector<uint8_t> data;
    bool operator==(const UnknownOption&) const = default;
};

class EdnsOption {
public:
    using Variant =
        std::variant<EcsOption, EdeOption, PaddingOption, NsidOption, CookieOption, UnknownOption>;

    EdnsOption() = default;
    template <typename T>
    EdnsOption(T value) : value_(std::move(value)) {}

    static EdnsOption ecs(EcsOption option) { return EdnsOption(std::move(option)); }
    static EdnsOption ede(EdeOption option) { return EdnsOption(std::move(option)); }
    static EdnsOption padding(std::vector<uint8_t> data) {
        return EdnsOption(PaddingOption{std::move(data)});
    }
    static EdnsOption padding(size_t length) {
        return EdnsOption(PaddingOption{std::vector<uint8_t>(length, 0)});
    }
    static EdnsOption nsid(std::vector<uint8_t> data) {
        return EdnsOption(NsidOption{std::move(data)});
    }
    static EdnsOption cookie(std::vector<uint8_t> data) {
        return EdnsOption(CookieOption{std::move(data)});
    }
    static EdnsOption unknown(uint16_t code, std::vector<uint8_t> data) {
        return EdnsOption(UnknownOption{code, std::move(data)});
    }

    const Variant& value() const noexcept { return value_; }
    uint16_t code() const noexcept;
    bool encode(std::vector<uint8_t>& out) const;

    bool operator==(const EdnsOption&) const = default;

private:
    Variant value_;
};

struct OptBuilder {
    uint16_t udp_size = 1232;
    bool do_bit = false;
    uint8_t ext_rcode = 0;
    uint8_t version = 0;
    uint16_t z = 0;
    std::vector<EdnsOption> options;

    OptBuilder() = default;
    explicit OptBuilder(uint16_t udp_size_value) : udp_size(udp_size_value) {}

    OptBuilder with_do_bit(bool value) const {
        OptBuilder copy = *this;
        copy.do_bit = value;
        return copy;
    }
    OptBuilder push_option(EdnsOption option) const {
        OptBuilder copy = *this;
        copy.options.push_back(std::move(option));
        return copy;
    }
    bool encode(std::vector<uint8_t>& out) const;

    bool operator==(const OptBuilder&) const = default;
};

struct OptInfo {
    uint16_t udp_size = 0;
    uint8_t ext_rcode = 0;
    uint8_t version = 0;
    bool do_bit = false;
    uint16_t z = 0;
    std::vector<EdnsOption> options;

    bool operator==(const OptInfo&) const = default;
};

std::optional<OptInfo> parse_opt(std::span<const uint8_t> wire);
bool pad_to_block(std::vector<uint8_t>& message, size_t block);
bool truncate_udp(std::vector<uint8_t>& message, size_t max);

// ---------------------------------------------------------------------
// build: message builder and parsed message

struct ResourceRecord {
    std::string name;
    uint16_t rtype = 0;
    uint16_t class_ = 0;
    uint32_t ttl = 0;
    RData rdata;

    ResourceRecord() = default;
    ResourceRecord(std::string name_value, uint16_t rtype_value, uint16_t class_value,
                   uint32_t ttl_value, RData rdata_value)
        : name(std::move(name_value)),
          rtype(rtype_value),
          class_(class_value),
          ttl(ttl_value),
          rdata(std::move(rdata_value)) {}

    bool operator==(const ResourceRecord&) const = default;
};

class MessageBuilder {
public:
    static std::optional<MessageBuilder> reply_to(std::span<const uint8_t> query);
    static MessageBuilder query(std::string_view name, uint16_t qtype, uint16_t qclass);

    MessageBuilder& set_id(uint16_t value) noexcept;
    MessageBuilder& set_rcode(uint8_t rcode) noexcept;
    MessageBuilder& set_authoritative(bool value) noexcept;
    MessageBuilder& set_recursion_available(bool value) noexcept;
    MessageBuilder& set_truncated(bool value) noexcept;
    MessageBuilder& set_recursion_desired(bool value) noexcept;
    MessageBuilder& set_authentic_data(bool value) noexcept;
    MessageBuilder& set_checking_disabled(bool value) noexcept;
    MessageBuilder& push_answer(ResourceRecord record);
    MessageBuilder& push_authority(ResourceRecord record);
    MessageBuilder& push_additional(ResourceRecord record);
    MessageBuilder& with_opt(OptBuilder opt);
    MessageBuilder& set_opt(OptBuilder opt) { return with_opt(std::move(opt)); }
    MessageBuilder& clear_opt() noexcept;

    std::optional<std::vector<uint8_t>> finish() const;

private:
    uint16_t id_ = 0;
    uint16_t flags_ = 0;
    std::vector<Question> questions_;
    std::vector<ResourceRecord> answers_;
    std::vector<ResourceRecord> authorities_;
    std::vector<ResourceRecord> additionals_;
    std::optional<OptBuilder> opt_;
};

std::optional<RData> parse_rdata(std::span<const uint8_t> wire, size_t start, size_t rdlength,
                                 uint16_t rtype);
std::optional<std::vector<SvcParam>> decode_svc_params(std::span<const uint8_t> bytes);

struct ParsedMessage {
    uint16_t id = 0;
    uint16_t flags = 0;
    std::vector<Question> questions;
    std::vector<ResourceRecord> answers;
    std::vector<ResourceRecord> authorities;
    std::vector<ResourceRecord> additionals;
    std::optional<OptBuilder> opt;

    static std::optional<ParsedMessage> parse(std::span<const uint8_t> wire);

    std::optional<std::vector<uint8_t>> to_wire() const;
    uint8_t rcode() const noexcept;
    void set_rcode(uint8_t rcode);
    bool is_response() const noexcept { return (flags & 0x8000) != 0; }
    const Question* question() const noexcept;
    std::vector<ip::Address> answer_addrs() const;
    std::vector<std::string> answer_cnames() const;
    bool strip_ipv6_hints();
    std::optional<OptBuilder> take_opt();
    std::span<const EdnsOption> opt_options() const noexcept;
    void push_opt_option(EdnsOption option);
    bool remove_opt_option(uint16_t code);
    bool truncate_to(size_t max);
    bool fits(size_t max) const;

    bool operator==(const ParsedMessage&) const = default;
};

}  // namespace diting::dns_wire
