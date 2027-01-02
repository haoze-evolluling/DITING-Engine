#include "kernels/dns_wire/dns_wire.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include "kernels/name/name.hpp"

namespace diting::dns_wire {
namespace {

constexpr uint16_t kTypeDname = 39;
constexpr size_t kMaxQuestions = 64;
constexpr size_t kMaxRecords = 256;
constexpr size_t kMaxReachable = 1024;

std::optional<size_t> checked_add(size_t left, size_t right) noexcept {
    if (left > static_cast<size_t>(-1) - right) {
        return std::nullopt;
    }
    return left + right;
}

std::unordered_set<std::string> reachable_set(std::span<const std::string> qnames,
                                              std::span<const AliasTarget> targets) {
    std::unordered_set<std::string> reachable;
    std::vector<std::string> pending;
    for (const auto& qname : qnames) {
        if (reachable.size() >= kMaxReachable) {
            break;
        }
        if (reachable.insert(qname).second) {
            pending.push_back(qname);
        }
    }
    while (!pending.empty()) {
        const std::string name = std::move(pending.back());
        pending.pop_back();
        for (const auto& target : targets) {
            if (target.owner == name && reachable.size() < kMaxReachable &&
                reachable.insert(target.name).second) {
                pending.push_back(target.name);
            }
            if (!target.dname || target.owner.empty()) {
                continue;
            }
            const size_t owner_len = target.owner.size();
            if (name.size() <= owner_len || name[name.size() - owner_len - 1] != '.' ||
                !name.ends_with(target.owner)) {
                continue;
            }
            if (reachable.size() >= kMaxReachable) {
                continue;
            }
            const std::string rewritten =
                name.substr(0, name.size() - owner_len) + target.name;
            if (reachable.insert(rewritten).second) {
                pending.push_back(rewritten);
            }
            if (reachable.size() < kMaxReachable && reachable.insert(target.name).second) {
                pending.push_back(target.name);
            }
        }
    }
    return reachable;
}

void extract_svc_params(std::span<const uint8_t> params, const std::string& owner,
                        std::vector<AliasTarget>& targets,
                        std::vector<std::pair<std::string, std::string>>& addrs) {
    auto rest = params;
    while (rest.size() >= 4) {
        const uint16_t key =
            static_cast<uint16_t>((static_cast<uint16_t>(rest[0]) << 8) | rest[1]);
        const size_t length =
            static_cast<size_t>((static_cast<uint16_t>(rest[2]) << 8) | rest[3]);
        rest = rest.subspan(4);
        if (length > rest.size()) {
            break;
        }
        const auto value = rest.first(length);
        if (key == kSvcbKeyEch) {
            for (const auto& target : ech_public_names(value)) {
                if (name::is_ech_public_name(target)) {
                    continue;
                }
                targets.push_back(AliasTarget{owner, target, ChainKind::Svcb, false});
            }
        } else if (key == kSvcbKeyIpv4Hint) {
            for (size_t at = 0; at + 4 <= value.size(); at += 4) {
                addrs.emplace_back(owner, format_ipv4(value.subspan(at, 4)));
            }
        } else if (key == kSvcbKeyIpv6Hint) {
            for (size_t at = 0; at + 16 <= value.size(); at += 16) {
                addrs.emplace_back(owner, format_ipv6(value.subspan(at, 16)));
            }
        }
        rest = rest.subspan(length);
    }
}

std::optional<std::string> ech_config_public_name(std::span<const uint8_t> config) {
    size_t offset = 3;
    if (offset + 2 > config.size()) {
        return std::nullopt;
    }
    const auto public_key_len = read_u16(config, offset);
    if (!public_key_len.has_value()) {
        return std::nullopt;
    }
    offset += 2 + static_cast<size_t>(*public_key_len);
    if (offset + 2 > config.size()) {
        return std::nullopt;
    }
    const auto cipher_len = read_u16(config, offset);
    if (!cipher_len.has_value()) {
        return std::nullopt;
    }
    offset += 2 + static_cast<size_t>(*cipher_len);
    if (offset + 2 > config.size()) {
        return std::nullopt;
    }
    offset += 1;
    const size_t length = config[offset];
    offset += 1;
    if (length == 0 || offset + length > config.size()) {
        return std::nullopt;
    }
    return name::clean_server_name(config.subspan(offset, length));
}

}  // namespace

std::vector<std::string> ech_public_names(std::span<const uint8_t> value) {
    std::vector<std::string> names;
    if (value.size() < 2) {
        return names;
    }
    const size_t list_len =
        static_cast<size_t>((static_cast<uint16_t>(value[0]) << 8) | value[1]);
    auto rest = value.subspan(2);
    if (list_len < rest.size()) {
        rest = rest.first(list_len);
    }
    while (rest.size() >= 4) {
        const uint16_t version =
            static_cast<uint16_t>((static_cast<uint16_t>(rest[0]) << 8) | rest[1]);
        const size_t length =
            static_cast<size_t>((static_cast<uint16_t>(rest[2]) << 8) | rest[3]);
        rest = rest.subspan(4);
        const bool truncated = length > rest.size();
        const auto config = truncated ? rest : rest.first(length);
        if (version >= 0xfe01 && version <= 0xfe0d) {
            if (auto public_name = ech_config_public_name(config); public_name.has_value()) {
                if (std::find(names.begin(), names.end(), *public_name) == names.end()) {
                    names.push_back(std::move(*public_name));
                }
            }
        }
        if (truncated || names.size() >= 4) {
            break;
        }
        rest = rest.subspan(length);
    }
    return names;
}

std::vector<ChainTarget> reachable_targets(std::span<const std::string> qnames,
                                           std::span<const AliasTarget> targets) {
    if (qnames.empty()) {
        return {};
    }
    const auto reachable = reachable_set(qnames, targets);
    std::vector<ChainTarget> result;
    for (const auto& target : targets) {
        if (reachable.find(target.name) != reachable.end()) {
            result.push_back(ChainTarget{target.name, target.kind});
        }
    }
    return result;
}

std::vector<std::string> reachable_names(std::span<const std::string> qnames,
                                         std::span<const AliasTarget> targets) {
    const auto reachable = reachable_set(qnames, targets);
    return std::vector<std::string>(reachable.begin(), reachable.end());
}

std::optional<ResponseChain> response_chain(std::span<const uint8_t> wire) {
    if (wire.size() < 12) {
        return std::nullopt;
    }
    if ((wire[2] & 0x80) == 0) {
        return std::nullopt;
    }
    const auto question_count_value = read_u16(wire, 4);
    const auto answer_count_value = read_u16(wire, 6);
    const auto authority_count_value = read_u16(wire, 8);
    const auto additional_count_value = read_u16(wire, 10);
    if (!question_count_value || !answer_count_value || !authority_count_value ||
        !additional_count_value) {
        return std::nullopt;
    }
    const size_t question_count = *question_count_value;
    const size_t answer_count = *answer_count_value;
    const size_t authority_count = *authority_count_value;
    const size_t additional_count = *additional_count_value;

    ResponseChain chain;
    chain.complete = true;
    std::vector<AliasTarget> targets;
    std::vector<std::pair<std::string, std::string>> addrs;
    size_t offset = 12;

    for (size_t index = 0; index < question_count; ++index) {
        if (index < kMaxQuestions) {
            auto unpacked = read_name(wire, offset, wire.size());
            if (unpacked.has_value() && !unpacked->first.empty() &&
                unpacked->second + 4 <= wire.size()) {
                chain.qnames.push_back(std::move(unpacked->first));
                const auto qtype = read_u16(wire, unpacked->second);
                if (!qtype.has_value()) {
                    return std::nullopt;
                }
                chain.qtypes.push_back(*qtype);
                offset = unpacked->second + 4;
                continue;
            }
        }
        chain.complete = false;
        const auto scanned = scan_name_wire(wire, offset);
        if (scanned.has_value() && *scanned + 4 <= wire.size()) {
            offset = *scanned + 4;
        } else {
            return std::nullopt;
        }
    }

    const size_t total = answer_count + authority_count + additional_count;
    const size_t records = std::min(total, kMaxRecords);
    if (total > kMaxRecords) {
        chain.complete = false;
    }
    for (size_t index = 0; index < records; ++index) {
        if (offset == wire.size()) {
            chain.complete = false;
            break;
        }
        auto unpacked = read_name(wire, offset, wire.size());
        std::string owner;
        size_t header_at = 0;
        if (!unpacked.has_value()) {
            chain.complete = false;
            const auto scanned = scan_name_wire(wire, offset);
            if (scanned.has_value() && *scanned + kRecordHeaderLen <= wire.size()) {
                const auto skipped_record = read_record_header(wire, *scanned);
                if (!skipped_record.has_value()) {
                    return std::nullopt;
                }
                const auto end = checked_add(*scanned + kRecordHeaderLen,
                                             skipped_record->rd_length);
                if (!end.has_value()) {
                    return std::nullopt;
                }
                if (*end > wire.size()) {
                    break;
                }
                offset = *end;
                continue;
            }
            break;
        }
        owner = std::move(unpacked->first);
        header_at = unpacked->second;
        if (header_at + kRecordHeaderLen > wire.size()) {
            chain.complete = false;
            break;
        }
        const auto record = read_record_header(wire, header_at);
        if (!record.has_value()) {
            return std::nullopt;
        }
        const size_t rdata = header_at + kRecordHeaderLen;
        const auto end_value = checked_add(rdata, record->rd_length);
        if (!end_value.has_value()) {
            chain.complete = false;
            break;
        }
        const size_t end = *end_value;
        if (end > wire.size()) {
            chain.complete = false;
            break;
        }
        if (record->rrtype == kTypeCname || record->rrtype == kTypeDname) {
            const auto target = read_name(wire, rdata, end);
            if (target.has_value() && !target->first.empty()) {
                targets.push_back(AliasTarget{owner, target->first, ChainKind::Cname,
                                              record->rrtype == kTypeDname});
            } else {
                chain.complete = false;
            }
        } else if (record->rrtype == kTypeSvcb || record->rrtype == kTypeHttps) {
            if (record->rd_length < 3) {
                chain.complete = false;
            } else {
                std::optional<std::string> target_name;
                size_t target_end = end;
                const auto target = read_name(wire, rdata + 2, end);
                if (target.has_value()) {
                    target_name = target->first.empty() ? owner : target->first;
                    target_end = target->second;
                } else {
                    chain.complete = false;
                    target_end = scan_name_wire(wire, rdata + 2).value_or(end);
                }
                if (target_name.has_value()) {
                    targets.push_back(
                        AliasTarget{owner, *target_name, ChainKind::Svcb, false});
                }
                const size_t params_start = std::min(target_end, end);
                extract_svc_params(wire.subspan(params_start, end - params_start), owner, targets,
                                   addrs);
            }
        } else if (record->rrtype == kTypeA && record->rd_length == 4) {
            addrs.emplace_back(owner, format_ipv4(wire.subspan(rdata, 4)));
        } else if (record->rrtype == kTypeAaaa && record->rd_length == 16) {
            addrs.emplace_back(owner, format_ipv6(wire.subspan(rdata, 16)));
        }
        offset = end;
    }

    if (!chain.complete && targets.empty() && addrs.empty() && chain.qnames.empty()) {
        return std::nullopt;
    }

    const auto reachable = reachable_set(chain.qnames, targets);
    for (const auto& target : targets) {
        if (reachable.find(target.name) != reachable.end()) {
            chain.targets.push_back(ChainTarget{target.name, target.kind});
        }
    }
    for (const auto& [owner, address] : addrs) {
        if (reachable.find(owner) != reachable.end()) {
            chain.addrs.push_back(address);
        }
    }
    return chain;
}

}  // namespace diting::dns_wire
