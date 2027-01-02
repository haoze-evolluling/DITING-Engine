#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace diting::sniffer {

enum class Kind : uint8_t {
    Unknown = 0,
    Tls = 1,
    Http = 2,
};

std::optional<Kind> kind_from_u8(uint8_t value) noexcept;

struct Sniffed {
    Kind kind = Kind::Unknown;
    std::vector<uint8_t> host;
    std::vector<std::string> candidates;
    bool ech = false;
    bool incomplete = false;
    bool h2c = false;

    bool operator==(const Sniffed&) const = default;
};

Sniffed classify(std::span<const uint8_t> data);

// ---------------------------------------------------------------------
// Hostname candidates shared by the TLS and HTTP parsers.

class Candidates {
public:
    Candidates() = default;

    bool is_empty() const noexcept { return first_.empty(); }
    const std::string& first() const noexcept { return first_; }
    const std::vector<std::string>& extra() const noexcept { return extra_; }
    std::vector<std::string> all() const;

    void add(std::string_view name);
    void add_all(const Candidates& other);

    bool operator==(const Candidates&) const = default;

private:
    std::string first_;
    std::vector<std::string> extra_;
};

// ---------------------------------------------------------------------
// Ports and probe caps.

inline constexpr std::array<uint16_t, 14> kSniPorts = {
    443, 8443, 80, 2053, 2083, 2087, 2096, 8080, 8888, 9443, 8000, 8081, 9000, 3128,
};
inline constexpr size_t kProbeMaxBytes = 8192;

bool is_sniff_port(uint16_t port) noexcept;

// ---------------------------------------------------------------------
// Payload layout.

inline constexpr uint8_t kLayoutVersion = 1;
inline constexpr uint8_t kKindUnknown = 0;
inline constexpr uint8_t kKindTls = 1;
inline constexpr uint8_t kKindHttp = 2;

struct DecodedPayload {
    uint8_t kind = 0;
    std::span<const uint8_t> host;
};

std::vector<uint8_t> encode_payload(uint8_t kind, std::span<const uint8_t> host);
std::optional<DecodedPayload> decode_payload(std::span<const uint8_t> data);

// ---------------------------------------------------------------------
// TLS ClientHello parsing.

inline constexpr uint16_t kEchExtensionType = 0xfe0d;
inline constexpr uint16_t kEchLegacyExtensionType = 0xffce;
inline constexpr size_t kMaxClientHelloSize = 64 * 1024;
inline constexpr std::string_view kEchPublicNames[] = {"cloudflare-ech.com"};

bool is_ech_public_name(std::string_view name) noexcept;

struct ClientHelloInfo {
    std::vector<uint8_t> server_name;
    std::vector<std::vector<uint8_t>> alpn_protocols;

    bool operator==(const ClientHelloInfo&) const = default;
};

struct NeedAtLeast {
    size_t bytes = 0;
    bool operator==(const NeedAtLeast&) const = default;
};

struct Invalid {
    bool operator==(const Invalid&) const = default;
};

using ClientHelloParse = std::variant<NeedAtLeast, ClientHelloInfo, Invalid>;

ClientHelloParse parse_client_hello(std::span<const uint8_t> data);
std::span<const uint8_t> parse_client_hello_sni(std::span<const uint8_t> record) noexcept;

enum class SniState {
    NeedMore,
    None,
    Found,
    Ech,
};

std::pair<Candidates, SniState> parse_client_hello_candidates(std::span<const uint8_t> data);
std::pair<Candidates, SniState> parse_tls_server_names_state(std::span<const uint8_t> data);
std::pair<std::string, SniState> parse_tls_server_name_state(std::span<const uint8_t> data);
std::optional<std::string> parse_tls_server_name(std::span<const uint8_t> data);

// ---------------------------------------------------------------------
// HTTP Host extraction.

enum class HttpHostState {
    None,
    NeedMore,
    Found,
};

inline constexpr std::string_view kH2cPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
inline constexpr std::string_view kH2cPrefaceMarker = "h2c-preface.marker.invalid";
inline constexpr size_t kMaxHttpHead = 8192;

bool is_h2c_preface(std::span<const uint8_t> bytes) noexcept;
bool looks_http_prefix(std::span<const uint8_t> bytes) noexcept;
Candidates parse_http_hosts(std::span<const uint8_t> bytes);
std::pair<Candidates, HttpHostState> parse_http_hosts_state(std::span<const uint8_t> input);
std::span<const uint8_t> go_trim_space_bytes(std::span<const uint8_t> bytes) noexcept;
bool looks_like_http_request(std::span<const uint8_t> bytes) noexcept;
std::span<const uint8_t> parse_http_host(std::span<const uint8_t> bytes) noexcept;

// ---------------------------------------------------------------------
// C ABI.

inline constexpr uint32_t kAbiVersion = 1;
inline constexpr uint32_t kStatusOk = 0;
inline constexpr uint32_t kStatusBadArgument = 1;

}  // namespace diting::sniffer

extern "C" {

uint32_t diting_sniffer_abi_version() noexcept;
uint32_t diting_sniffer_classify(const uint8_t* data, size_t length, uint8_t** out,
                                 size_t* out_len) noexcept;
void diting_sniffer_free_bytes(uint8_t* pointer, size_t length) noexcept;
}
