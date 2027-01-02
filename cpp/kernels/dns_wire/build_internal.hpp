#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "kernels/dns_wire/dns_wire.hpp"

namespace diting::dns_wire::detail {

struct MessageSections {
    uint16_t id = 0;
    uint16_t flags = 0;
    std::span<const Question> questions;
    std::span<const ResourceRecord> answers;
    std::span<const ResourceRecord> authorities;
    std::span<const ResourceRecord> additionals;
    const OptBuilder* opt = nullptr;
};

std::optional<std::vector<uint8_t>> encode_message(const MessageSections& sections);
bool encode_record(const ResourceRecord& record, NameWriter& names, std::vector<uint8_t>& out);
std::optional<std::vector<EdnsOption>> decode_options(std::span<const uint8_t> data);

}  // namespace diting::dns_wire::detail
