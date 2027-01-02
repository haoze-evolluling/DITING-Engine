#include "kernels/sniffer/sniffer.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "kernels/name/name.hpp"

namespace diting::sniffer {
namespace {

constexpr uint16_t kSniExtension = 0x0000;
constexpr uint16_t kAlpnExtension = 0x0010;

uint16_t u16_at(std::span<const uint8_t> data, size_t at) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[at]) << 8) | data[at + 1]);
}

bool skip(std::span<const uint8_t> data, size_t& at, size_t len) noexcept {
    if (data.size() - at < len) {
        return false;
    }
    at += len;
    return true;
}

bool skip_u8_vec(std::span<const uint8_t> data, size_t& at) noexcept {
    if (data.size() - at < 1) {
        return false;
    }
    const size_t len = data[at];
    at += 1;
    return skip(data, at, len);
}

bool skip_u16_vec(std::span<const uint8_t> data, size_t& at) noexcept {
    if (data.size() - at < 2) {
        return false;
    }
    const size_t len = u16_at(data, at);
    at += 2;
    return skip(data, at, len);
}

ClientHelloParse parse_handshake(std::span<const uint8_t> ch) {
    size_t position = 0;
    if (!skip(ch, position, 2 + 32) || !skip_u8_vec(ch, position) ||
        !skip_u16_vec(ch, position) || !skip_u8_vec(ch, position)) {
        return Invalid{};
    }
    if (ch.size() - position < 2) {
        return Invalid{};
    }
    const size_t extension_len = u16_at(ch, position);
    position += 2;
    if (extension_len != ch.size() - position) {
        return Invalid{};
    }
    const size_t end = position + extension_len;
    ClientHelloInfo info;
    while (position < end) {
        if (end - position < 4) {
            return Invalid{};
        }
        const uint16_t kind = u16_at(ch, position);
        const size_t len = u16_at(ch, position + 2);
        position += 4;
        if (end - position < len) {
            return Invalid{};
        }
        const auto extension = ch.subspan(position, len);
        if (kind == kSniExtension) {
            if (extension.size() < 2 || static_cast<size_t>(u16_at(extension, 0)) !=
                                            extension.size() - 2) {
                return Invalid{};
            }
            size_t cursor = 2;
            while (cursor < extension.size()) {
                if (extension.size() - cursor < 3) {
                    return Invalid{};
                }
                const uint8_t name_type = extension[cursor];
                const size_t name_len = u16_at(extension, cursor + 1);
                cursor += 3;
                if (extension.size() - cursor < name_len) {
                    return Invalid{};
                }
                if (name_type == 0 && info.server_name.empty()) {
                    const auto name = extension.subspan(cursor, name_len);
                    info.server_name.assign(name.begin(), name.end());
                }
                cursor += name_len;
            }
        } else if (kind == kAlpnExtension) {
            if (extension.size() < 2 ||
                static_cast<size_t>(u16_at(extension, 0)) != extension.size() - 2 ||
                extension.size() == 2) {
                return Invalid{};
            }
            size_t cursor = 2;
            while (cursor < extension.size()) {
                const size_t len = extension[cursor];
                cursor += 1;
                if (len == 0 || extension.size() - cursor < len) {
                    return Invalid{};
                }
                const auto protocol = extension.subspan(cursor, len);
                info.alpn_protocols.emplace_back(protocol.begin(), protocol.end());
                cursor += len;
            }
        }
        position += len;
    }
    return info;
}

Candidates parse_server_name_list(std::span<const uint8_t> data) {
    Candidates candidates;
    if (data.size() < 2) {
        return candidates;
    }
    const size_t list_len = u16_at(data, 0);
    data = data.subspan(2);
    if (list_len < data.size()) {
        data = data.first(list_len);
    }
    while (data.size() >= 3) {
        const uint8_t name_type = data[0];
        const size_t name_len = u16_at(data, 1);
        data = data.subspan(3);
        if (name_len > data.size()) {
            break;
        }
        if (name_type == 0) {
            if (auto name = name::clean_server_name(data.first(name_len)); name.has_value()) {
                candidates.add(*name);
                if (candidates.extra().size() >= 7) {
                    break;
                }
            }
        }
        data = data.subspan(name_len);
    }
    return candidates;
}

Candidates partial_candidates(std::span<const uint8_t> handshake) {
    if (handshake.size() < 4 || handshake[0] != 0x01) {
        return Candidates{};
    }
    return parse_client_hello_candidates(handshake).first;
}

}  // namespace

bool is_ech_public_name(std::string_view name) noexcept {
    return name::is_ech_public_name(name);
}

std::pair<Candidates, SniState> parse_client_hello_candidates(std::span<const uint8_t> data) {
    if (data.size() < 4 + 2 + 32 || data[0] != 0x01) {
        return {Candidates{}, SniState::None};
    }
    size_t offset = 4 + 2 + 32;
    if (offset + 1 > data.size()) {
        return {Candidates{}, SniState::None};
    }
    const size_t session_len = data[offset];
    offset += 1 + session_len;
    if (offset + 2 > data.size()) {
        return {Candidates{}, SniState::None};
    }
    const size_t cipher_len = u16_at(data, offset);
    offset += 2 + cipher_len;
    if (offset + 1 > data.size()) {
        return {Candidates{}, SniState::None};
    }
    const size_t compression_len = data[offset];
    offset += 1 + compression_len;
    if (offset + 2 > data.size()) {
        return {Candidates{}, SniState::None};
    }
    const size_t extension_total = u16_at(data, offset);
    offset += 2;
    size_t end = offset + extension_total;
    if (end > data.size()) {
        end = data.size();
    }
    Candidates candidates;
    bool ech = false;
    while (offset + 4 <= end) {
        const uint16_t kind = u16_at(data, offset);
        const size_t len = u16_at(data, offset + 2);
        offset += 4;
        if (offset + len > end) {
            break;
        }
        if (kind == kEchExtensionType || kind == kEchLegacyExtensionType) {
            ech = true;
        } else if (kind == kSniExtension) {
            const auto found = parse_server_name_list(data.subspan(offset, len));
            candidates.add_all(found);
        }
        offset += len;
    }
    if (ech) {
        return {candidates, SniState::Ech};
    }
    if (!candidates.is_empty()) {
        return {candidates, SniState::Found};
    }
    return {Candidates{}, SniState::None};
}

ClientHelloParse parse_client_hello(std::span<const uint8_t> data) {
    if (data.size() > kMaxClientHelloSize) {
        return Invalid{};
    }
    size_t record_at = 0;
    std::vector<uint8_t> handshake;
    std::optional<size_t> expected_handshake;
    while (true) {
        if (data.size() - record_at < 5) {
            return NeedAtLeast{record_at + 5};
        }
        if (data[record_at] != 0x16 || data[record_at + 1] != 0x03) {
            return Invalid{};
        }
        const size_t record_len = u16_at(data, record_at + 3);
        if (record_len == 0 || record_len + record_at + 5 > kMaxClientHelloSize) {
            return Invalid{};
        }
        const size_t body_at = record_at + 5;
        const size_t available = std::min(data.size() - body_at, record_len);
        const auto body = data.subspan(body_at, available);
        handshake.insert(handshake.end(), body.begin(), body.end());
        if (handshake.size() >= 4 && !expected_handshake.has_value()) {
            if (handshake[0] != 0x01) {
                return Invalid{};
            }
            expected_handshake = 4 + (static_cast<size_t>(handshake[1]) << 16) +
                                 (static_cast<size_t>(handshake[2]) << 8) + handshake[3];
            if (*expected_handshake > kMaxClientHelloSize) {
                return Invalid{};
            }
        }
        if (expected_handshake.has_value() && handshake.size() >= *expected_handshake) {
            const size_t expected = *expected_handshake;
            return parse_handshake(
                std::span<const uint8_t>(handshake).subspan(4, expected - 4));
        }
        if (available < record_len) {
            return NeedAtLeast{body_at + record_len};
        }
        record_at = body_at + record_len;
        if (record_at >= data.size() &&
            handshake.size() < expected_handshake.value_or(static_cast<size_t>(-1))) {
            return NeedAtLeast{record_at + 5};
        }
    }
}

std::span<const uint8_t> parse_client_hello_sni(std::span<const uint8_t> record) noexcept {
    if (record.size() < 5 || record[0] != 0x16) {
        return {};
    }
    const size_t record_len = std::min<size_t>(u16_at(record, 3), record.size() - 5);
    const auto body = record.subspan(5, record_len);
    if (body.size() < 4 || body[0] != 0x01) {
        return {};
    }
    const auto ch = body.subspan(4);
    if (ch.size() < 35) {
        return {};
    }
    size_t position = 34;
    const size_t session_len = ch[position];
    position += 1 + session_len;
    if (position + 2 > ch.size()) {
        return {};
    }
    const size_t cipher_len = u16_at(ch, position);
    position += 2 + cipher_len;
    if (position + 1 > ch.size()) {
        return {};
    }
    const size_t compression_len = ch[position];
    position += 1 + compression_len;
    if (position + 2 > ch.size()) {
        return {};
    }
    const size_t extension_len = u16_at(ch, position);
    position += 2;
    const size_t extension_end = std::min(position + extension_len, ch.size());
    while (extension_end - position >= 4) {
        const uint16_t kind = u16_at(ch, position);
        const size_t len = u16_at(ch, position + 2);
        position += 4;
        if (extension_end - position < len) {
            return {};
        }
        if (kind == kSniExtension) {
            const auto extension = ch.subspan(position, len);
            if (extension.size() < 5) {
                return {};
            }
            const size_t list_len = u16_at(extension, 0);
            if (list_len + 2 > extension.size() || extension[2] != 0) {
                return {};
            }
            const size_t name_len = u16_at(extension, 3);
            if (name_len + 5 > extension.size()) {
                return {};
            }
            return extension.subspan(5, name_len);
        }
        position += len;
    }
    return {};
}

std::pair<Candidates, SniState> parse_tls_server_names_state(std::span<const uint8_t> data) {
    if (data.size() > kMaxClientHelloSize) {
        return {Candidates{}, SniState::None};
    }
    if (data.size() < 5) {
        if (data.empty() || data[0] == 0x16) {
            return {Candidates{}, SniState::NeedMore};
        }
        return {Candidates{}, SniState::None};
    }
    if (data[0] != 0x16) {
        return {Candidates{}, SniState::None};
    }
    const size_t record_len = u16_at(data, 3);
    if (record_len <= 18432 && data.size() - 5 >= record_len && record_len >= 4) {
        const size_t total =
            4 + ((static_cast<size_t>(data[6]) << 16) | (static_cast<size_t>(data[7]) << 8) |
                 data[8]);
        if (total <= record_len) {
            auto [candidates, state] = parse_client_hello_candidates(data.subspan(5, total));
            auto rest = data.subspan(5 + record_len);
            while (rest.size() >= 5 && rest[0] == 0x16) {
                const size_t next_len = u16_at(rest, 3);
                if (next_len > 18432 || rest.size() - 5 < next_len || next_len < 4) {
                    break;
                }
                const size_t next_total =
                    4 + ((static_cast<size_t>(rest[6]) << 16) |
                         (static_cast<size_t>(rest[7]) << 8) | rest[8]);
                if (next_total > next_len) {
                    break;
                }
                auto [more, next_state] = parse_client_hello_candidates(rest.subspan(5, next_total));
                if (next_state == SniState::Ech && state != SniState::Ech) {
                    state = SniState::Ech;
                }
                candidates.add_all(more);
                if (state == SniState::None && !candidates.is_empty()) {
                    state = SniState::Found;
                }
                rest = rest.subspan(5 + next_len);
            }
            return {candidates, state};
        }
    }
    std::vector<uint8_t> handshake;
    while (data.size() >= 5) {
        if (data[0] == 0x14) {
            const size_t len = u16_at(data, 3);
            if (len > 18432) {
                return {Candidates{}, SniState::None};
            }
            if (data.size() - 5 < len) {
                const auto tail = data.subspan(5);
                handshake.insert(handshake.end(), tail.begin(), tail.end());
                return {partial_candidates(handshake), SniState::NeedMore};
            }
            data = data.subspan(5 + len);
            continue;
        }
        if (data[0] != 0x16) {
            return {Candidates{}, SniState::None};
        }
        const size_t len = u16_at(data, 3);
        if (len > 18432) {
            return {Candidates{}, SniState::None};
        }
        if (data.size() - 5 < len) {
            const auto tail = data.subspan(5);
            handshake.insert(handshake.end(), tail.begin(), tail.end());
            return {partial_candidates(handshake), SniState::NeedMore};
        }
        const auto chunk = data.subspan(5, len);
        handshake.insert(handshake.end(), chunk.begin(), chunk.end());
        data = data.subspan(5 + len);
        if (handshake.size() >= 4) {
            const size_t total =
                4 + ((static_cast<size_t>(handshake[1]) << 16) |
                     (static_cast<size_t>(handshake[2]) << 8) | handshake[3]);
            if (total > 65536) {
                return {Candidates{}, SniState::None};
            }
            if (handshake.size() >= total) {
                handshake.resize(total);
                break;
            }
        }
        if (data.empty()) {
            return {partial_candidates(handshake), SniState::NeedMore};
        }
    }
    if (handshake.size() < 4) {
        return {Candidates{}, SniState::NeedMore};
    }
    const size_t total = 4 + ((static_cast<size_t>(handshake[1]) << 16) |
                              (static_cast<size_t>(handshake[2]) << 8) | handshake[3]);
    if (handshake.size() < total) {
        return {partial_candidates(handshake), SniState::NeedMore};
    }
    return parse_client_hello_candidates(std::span<const uint8_t>(handshake).first(total));
}

std::pair<std::string, SniState> parse_tls_server_name_state(std::span<const uint8_t> data) {
    auto [candidates, state] = parse_tls_server_names_state(data);
    return {candidates.first(), state};
}

std::optional<std::string> parse_tls_server_name(std::span<const uint8_t> data) {
    auto [candidates, state] = parse_tls_server_names_state(data);
    if (state == SniState::Found) {
        return candidates.first();
    }
    return std::nullopt;
}

}  // namespace diting::sniffer
