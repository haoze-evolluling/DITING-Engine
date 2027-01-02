#include "kernels/sniffer/internal.hpp"
#include "kernels/sniffer/sniffer.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/wrap_codec.hpp"
#include "common/wrap_ffi.hpp"

namespace {

using diting::ffi::wrap::Reader;
using diting::ffi::wrap::Writer;
using diting::sniffer::Candidates;
using diting::sniffer::ClientHelloInfo;
using diting::sniffer::ClientHelloParse;
using diting::sniffer::HttpHostState;
using diting::sniffer::Invalid;
using diting::sniffer::Kind;
using diting::sniffer::NeedAtLeast;
using diting::sniffer::SniState;
using diting::sniffer::Sniffed;

uint8_t sni_state_code(SniState state) noexcept {
    switch (state) {
        case SniState::NeedMore:
            return 0;
        case SniState::None:
            return 1;
        case SniState::Found:
            return 2;
        case SniState::Ech:
            return 3;
    }
    return 1;
}

uint8_t http_state_code(HttpHostState state) noexcept {
    switch (state) {
        case HttpHostState::None:
            return 0;
        case HttpHostState::NeedMore:
            return 1;
        case HttpHostState::Found:
            return 2;
    }
    return 0;
}

uint8_t kind_code(Kind kind) noexcept {
    switch (kind) {
        case Kind::Unknown:
            return 0;
        case Kind::Tls:
            return 1;
        case Kind::Http:
            return 2;
    }
    return 0;
}

void write_candidates(Writer& out, const Candidates& candidates) {
    const auto all = candidates.all();
    out.list(all.size(), [&](Writer& writer, size_t index) { writer.text(all[index]); });
}

void write_subspan(Writer& out, std::span<const uint8_t> input,
                   std::span<const uint8_t> part) {
    if (part.empty() || input.empty() || part.data() < input.data() ||
        part.data() > input.data() + input.size()) {
        out.u64(0);
        out.u64(0);
        return;
    }
    out.u64(static_cast<uint64_t>(part.data() - input.data()));
    out.u64(static_cast<uint64_t>(part.size()));
}

void write_sniffed(Writer& out, const Sniffed& sniffed) {
    out.u8(kind_code(sniffed.kind));
    out.bytes(sniffed.host);
    out.list(sniffed.candidates.size(), [&](Writer& writer, size_t index) {
        writer.text(sniffed.candidates[index]);
    });
    out.boolean(sniffed.ech);
    out.boolean(sniffed.incomplete);
    out.boolean(sniffed.h2c);
}

}  // namespace

extern "C" {

uint32_t diting_cpp_sniffer_call(uint32_t opcode, const uint8_t* input, size_t input_len,
                                 uint8_t** out, size_t* out_len) noexcept {
    if (out == nullptr || out_len == nullptr || (input == nullptr && input_len != 0)) {
        return 1;
    }
    try {
        const std::span<const uint8_t> data =
            input_len == 0 ? std::span<const uint8_t>{} : std::span<const uint8_t>{input, input_len};
        Reader in(data);
        Writer writer;
        switch (opcode) {
            case 0: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                write_sniffed(writer, diting::sniffer::classify(*bytes));
                break;
            }
            case 1: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto parsed = diting::sniffer::parse_client_hello(*bytes);
                if (const auto* need = std::get_if<NeedAtLeast>(&parsed); need != nullptr) {
                    writer.u8(0);
                    writer.u64(static_cast<uint64_t>(need->bytes));
                } else if (const auto* info = std::get_if<ClientHelloInfo>(&parsed);
                           info != nullptr) {
                    writer.u8(1);
                    writer.bytes(info->server_name);
                    writer.list(info->alpn_protocols.size(), [&](Writer& w, size_t index) {
                        w.bytes(info->alpn_protocols[index]);
                    });
                } else {
                    writer.u8(2);
                }
                break;
            }
            case 2: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                write_subspan(writer, *bytes, diting::sniffer::parse_client_hello_sni(*bytes));
                break;
            }
            case 3: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto [name, state] = diting::sniffer::parse_tls_server_name_state(*bytes);
                writer.text(name);
                writer.u8(sni_state_code(state));
                break;
            }
            case 4: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto [candidates, state] =
                    diting::sniffer::parse_tls_server_names_state(*bytes);
                write_candidates(writer, candidates);
                writer.u8(sni_state_code(state));
                break;
            }
            case 5: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto [candidates, state] =
                    diting::sniffer::parse_client_hello_candidates(*bytes);
                write_candidates(writer, candidates);
                writer.u8(sni_state_code(state));
                break;
            }
            case 6: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto name = diting::sniffer::parse_tls_server_name(*bytes);
                writer.opt(name, [](Writer& w, const std::string& value) { w.text(value); });
                break;
            }
            case 7: {
                const auto text = in.text();
                if (!text.has_value() || !in.at_end()) {
                    return 2;
                }
                writer.boolean(diting::sniffer::is_ech_public_name(*text));
                break;
            }
            case 8: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                writer.boolean(diting::sniffer::is_h2c_preface(*bytes));
                break;
            }
            case 9: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                writer.boolean(diting::sniffer::looks_http_prefix(*bytes));
                break;
            }
            case 10: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                write_candidates(writer, diting::sniffer::parse_http_hosts(*bytes));
                break;
            }
            case 11: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto [candidates, state] = diting::sniffer::parse_http_hosts_state(*bytes);
                write_candidates(writer, candidates);
                writer.u8(http_state_code(state));
                break;
            }
            case 12: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                writer.boolean(diting::sniffer::looks_like_http_request(*bytes));
                break;
            }
            case 13: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                write_subspan(writer, *bytes, diting::sniffer::parse_http_host(*bytes));
                break;
            }
            case 14: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                write_subspan(writer, *bytes, diting::sniffer::go_trim_space_bytes(*bytes));
                break;
            }
            case 15: {
                const auto port = in.u16();
                if (!port.has_value() || !in.at_end()) {
                    return 2;
                }
                writer.boolean(diting::sniffer::is_sniff_port(*port));
                break;
            }
            case 16: {
                const auto kind = in.u8();
                const auto host = in.bytes();
                if (!kind.has_value() || !host.has_value() || !in.at_end()) {
                    return 2;
                }
                writer.bytes(diting::sniffer::encode_payload(*kind, *host));
                break;
            }
            case 17: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                if (bytes->size() < 6) {
                    writer.u8(1);
                    writer.u64(static_cast<uint64_t>(bytes->size()));
                } else if ((*bytes)[0] != diting::sniffer::kLayoutVersion) {
                    writer.u8(2);
                    writer.u8((*bytes)[0]);
                } else if ((*bytes)[1] > diting::sniffer::kKindHttp) {
                    writer.u8(3);
                    writer.u8((*bytes)[1]);
                } else {
                    const size_t declared =
                        static_cast<size_t>((*bytes)[2]) |
                        (static_cast<size_t>((*bytes)[3]) << 8) |
                        (static_cast<size_t>((*bytes)[4]) << 16) |
                        (static_cast<size_t>((*bytes)[5]) << 24);
                    if (declared != bytes->size() - 6) {
                        writer.u8(4);
                        writer.u64(static_cast<uint64_t>(declared));
                        writer.u64(static_cast<uint64_t>(bytes->size() - 6));
                    } else {
                        writer.u8(0);
                        writer.u8((*bytes)[1]);
                    }
                }
                break;
            }
            case 18: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                const auto host = diting::sniffer::detail::clean_http_host(*bytes);
                writer.opt(host, [](Writer& w, const std::string& value) { w.text(value); });
                break;
            }
            case 19: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                write_subspan(writer, *bytes, diting::sniffer::detail::trim_space(*bytes));
                break;
            }
            default:
                return 1;
        }
        return diting::ffi::wrap::finish(std::move(writer.data), out, out_len);
    } catch (...) {
        return 3;
    }
}

}
