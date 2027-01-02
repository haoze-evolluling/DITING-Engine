#include "kernels/sniffer/sniffer.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace diting::sniffer {

std::optional<Kind> kind_from_u8(uint8_t value) noexcept {
    switch (value) {
        case kKindUnknown:
            return Kind::Unknown;
        case kKindTls:
            return Kind::Tls;
        case kKindHttp:
            return Kind::Http;
        default:
            return std::nullopt;
    }
}

Sniffed classify(std::span<const uint8_t> data) {
    if (data.size() >= 3 && data[0] == 0x16 && data[1] == 0x03) {
        auto [candidates, state] = parse_tls_server_names_state(data);
        Sniffed sniffed;
        sniffed.kind = Kind::Tls;
        sniffed.candidates = candidates.all();
        if (!sniffed.candidates.empty()) {
            const auto& first = sniffed.candidates.front();
            sniffed.host.assign(first.begin(), first.end());
        }
        sniffed.ech = state == SniState::Ech;
        sniffed.incomplete = state == SniState::NeedMore;
        return sniffed;
    }
    if (looks_http_prefix(data)) {
        if (is_h2c_preface(data)) {
            Sniffed sniffed;
            sniffed.h2c = true;
            return sniffed;
        }
        auto [candidates, state] = parse_http_hosts_state(data);
        if (state == HttpHostState::Found) {
            Sniffed sniffed;
            sniffed.kind = Kind::Http;
            sniffed.candidates = candidates.all();
            if (!sniffed.candidates.empty()) {
                const auto& first = sniffed.candidates.front();
                sniffed.host.assign(first.begin(), first.end());
            }
            return sniffed;
        }
        if (state == HttpHostState::NeedMore) {
            const auto list = candidates.all();
            bool in_progress = !list.empty();
            if (!in_progress) {
                const size_t limit = std::min<size_t>(data.size(), kMaxHttpHead);
                for (size_t index = 0; index < limit; ++index) {
                    if (data[index] == ' ' || data[index] == '\t') {
                        in_progress = true;
                        break;
                    }
                }
            }
            if (!in_progress) {
                return Sniffed{};
            }
            Sniffed sniffed;
            sniffed.incomplete = true;
            sniffed.candidates = list;
            if (!sniffed.candidates.empty()) {
                const auto& first = sniffed.candidates.front();
                sniffed.host.assign(first.begin(), first.end());
                sniffed.kind = Kind::Http;
            }
            return sniffed;
        }
    }
    return Sniffed{};
}

}  // namespace diting::sniffer
