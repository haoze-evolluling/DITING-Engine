#include "kernels/dns_wire/dns_wire.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace diting::dns_wire {
namespace {

bool write_character_string(std::vector<uint8_t>& out, std::span<const uint8_t> value) {
    if (value.size() > 0xff) {
        return false;
    }
    out.push_back(static_cast<uint8_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
    return true;
}

bool write_character_string(std::vector<uint8_t>& out, std::string_view value) {
    return write_character_string(
        out, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(value.data()),
                                      value.size()));
}

void push_u16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value & 0xff));
}

void push_u32(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>((value >> 16) & 0xff));
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>(value & 0xff));
}

bool write_svcb(const SvcbRData& data, std::vector<uint8_t>& out) {
    push_u16(out, data.priority);
    if (!pack_name(data.target, out)) {
        return false;
    }
    std::vector<const SvcParam*> params;
    params.reserve(data.params.size());
    for (const auto& param : data.params) {
        params.push_back(&param);
    }
    std::stable_sort(params.begin(), params.end(),
                     [](const SvcParam* left, const SvcParam* right) {
                         return left->key < right->key;
                     });
    for (size_t index = 1; index < params.size(); ++index) {
        if (params[index - 1]->key == params[index]->key) {
            return false;
        }
    }
    for (const SvcParam* param : params) {
        if (param->value.size() > 0xffff) {
            return false;
        }
        push_u16(out, param->key);
        push_u16(out, static_cast<uint16_t>(param->value.size()));
        out.insert(out.end(), param->value.begin(), param->value.end());
    }
    return true;
}

}  // namespace

std::optional<SvcParam> SvcParam::alpn(std::span<const std::string_view> protocols) {
    std::vector<uint8_t> value;
    for (const auto protocol : protocols) {
        if (protocol.empty() || protocol.size() > 0xff) {
            return std::nullopt;
        }
        value.push_back(static_cast<uint8_t>(protocol.size()));
        value.insert(value.end(), protocol.begin(), protocol.end());
    }
    return SvcParam(kSvcbKeyAlpn, std::move(value));
}

std::optional<SvcParam> SvcParam::alpn(std::initializer_list<std::string_view> protocols) {
    return alpn(std::span<const std::string_view>(protocols.begin(), protocols.size()));
}

SvcParam SvcParam::no_default_alpn() {
    return SvcParam(kSvcbKeyNoDefaultAlpn, {});
}

SvcParam SvcParam::port(uint16_t port) {
    return SvcParam(kSvcbKeyPort,
                    {static_cast<uint8_t>(port >> 8), static_cast<uint8_t>(port & 0xff)});
}

SvcParam SvcParam::ipv4hint(std::span<const ip::V4> addresses) {
    std::vector<uint8_t> value;
    value.reserve(addresses.size() * 4);
    for (const auto& address : addresses) {
        value.insert(value.end(), address.octets.begin(), address.octets.end());
    }
    return SvcParam(kSvcbKeyIpv4Hint, std::move(value));
}

SvcParam SvcParam::ipv6hint(std::span<const ip::V6> addresses) {
    std::vector<uint8_t> value;
    value.reserve(addresses.size() * 16);
    for (const auto& address : addresses) {
        value.insert(value.end(), address.octets.begin(), address.octets.end());
    }
    return SvcParam(kSvcbKeyIpv6Hint, std::move(value));
}

SvcParam SvcParam::dohpath(std::string_view path) {
    return SvcParam(kSvcbKeyDohpath,
                    std::vector<uint8_t>(path.begin(), path.end()));
}

RData RData::txt(std::initializer_list<std::string_view> values) {
    std::vector<std::vector<uint8_t>> strings;
    for (const auto value : values) {
        strings.emplace_back(value.begin(), value.end());
    }
    return RData(TxtData{std::move(strings)});
}

std::optional<uint16_t> RData::rtype() const noexcept {
    return std::visit(
        [](const auto& data) -> std::optional<uint16_t> {
            using T = std::decay_t<decltype(data)>;
            if constexpr (std::is_same_v<T, AData>) {
                return kTypeA;
            } else if constexpr (std::is_same_v<T, AaaaData>) {
                return kTypeAaaa;
            } else if constexpr (std::is_same_v<T, CnameData>) {
                return kTypeCname;
            } else if constexpr (std::is_same_v<T, PtrData>) {
                return kTypePtr;
            } else if constexpr (std::is_same_v<T, NsData>) {
                return kTypeNs;
            } else if constexpr (std::is_same_v<T, SoaData>) {
                return kTypeSoa;
            } else if constexpr (std::is_same_v<T, MxData>) {
                return kTypeMx;
            } else if constexpr (std::is_same_v<T, TxtData>) {
                return kTypeTxt;
            } else if constexpr (std::is_same_v<T, SrvData>) {
                return kTypeSrv;
            } else if constexpr (std::is_same_v<T, HttpsData>) {
                return kTypeHttps;
            } else if constexpr (std::is_same_v<T, SvcbData>) {
                return kTypeSvcb;
            } else if constexpr (std::is_same_v<T, HinfoData>) {
                return kTypeHinfo;
            } else if constexpr (std::is_same_v<T, CaaData>) {
                return kTypeCaa;
            } else if constexpr (std::is_same_v<T, NaptrData>) {
                return kTypeNaptr;
            } else {
                return std::nullopt;
            }
        },
        value_);
}

bool RData::encode(NameWriter& names, std::vector<uint8_t>& out) const {
    return std::visit(
        [&](const auto& data) -> bool {
            using T = std::decay_t<decltype(data)>;
            if constexpr (std::is_same_v<T, AData>) {
                out.insert(out.end(), data.address.octets.begin(), data.address.octets.end());
            } else if constexpr (std::is_same_v<T, AaaaData>) {
                out.insert(out.end(), data.address.octets.begin(), data.address.octets.end());
            } else if constexpr (std::is_same_v<T, CnameData> || std::is_same_v<T, PtrData> ||
                                 std::is_same_v<T, NsData>) {
                if (!names.write_name(out, data.target)) {
                    return false;
                }
            } else if constexpr (std::is_same_v<T, SoaData>) {
                if (!names.write_name(out, data.mname) || !names.write_name(out, data.rname)) {
                    return false;
                }
                for (uint32_t value : {data.serial, data.refresh, data.retry, data.expire,
                                       data.minimum}) {
                    push_u32(out, value);
                }
            } else if constexpr (std::is_same_v<T, MxData>) {
                push_u16(out, data.preference);
                if (!names.write_name(out, data.exchange)) {
                    return false;
                }
            } else if constexpr (std::is_same_v<T, TxtData>) {
                for (const auto& string : data.strings) {
                    if (!write_character_string(out, string)) {
                        return false;
                    }
                }
            } else if constexpr (std::is_same_v<T, SrvData>) {
                push_u16(out, data.priority);
                push_u16(out, data.weight);
                push_u16(out, data.port);
                if (!names.write_name(out, data.target)) {
                    return false;
                }
            } else if constexpr (std::is_same_v<T, SvcbData> || std::is_same_v<T, HttpsData>) {
                if (!write_svcb(data.data, out)) {
                    return false;
                }
            } else if constexpr (std::is_same_v<T, HinfoData>) {
                if (!write_character_string(out, data.cpu) ||
                    !write_character_string(out, data.os)) {
                    return false;
                }
            } else if constexpr (std::is_same_v<T, CaaData>) {
                out.push_back(data.flags);
                if (!write_character_string(out, data.tag)) {
                    return false;
                }
                out.insert(out.end(), data.value.begin(), data.value.end());
            } else if constexpr (std::is_same_v<T, NaptrData>) {
                push_u16(out, data.order);
                push_u16(out, data.preference);
                for (const auto& value : {data.flags, data.services, data.regexp}) {
                    if (!write_character_string(out, value)) {
                        return false;
                    }
                }
                if (!pack_name(data.replacement, out)) {
                    return false;
                }
            } else {
                out.insert(out.end(), data.bytes.begin(), data.bytes.end());
            }
            return true;
        },
        value_);
}

}  // namespace diting::dns_wire
