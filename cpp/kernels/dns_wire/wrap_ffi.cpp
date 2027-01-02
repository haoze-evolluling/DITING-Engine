#include "kernels/dns_wire/build_internal.hpp"
#include "kernels/dns_wire/dns_wire.hpp"
#include "kernels/dns_wire/wrap_codec.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/ip_address.hpp"
#include "common/wrap_codec.hpp"
#include "common/wrap_ffi.hpp"

namespace {

using diting::ffi::wrap::Reader;
using diting::ffi::wrap::Writer;
using diting::ip::Address;
using diting::ip::V4;
using diting::ip::V6;
using namespace diting::dns_wire;
using diting::dns_wire::wrap::read_edns_option;
using diting::dns_wire::wrap::read_opt_builder;
using diting::dns_wire::wrap::read_parsed_message;
using diting::dns_wire::wrap::read_question;
using diting::dns_wire::wrap::read_rdata;
using diting::dns_wire::wrap::read_resource_record;
using diting::dns_wire::wrap::write_edns_option;
using diting::dns_wire::wrap::write_opt_builder;
using diting::dns_wire::wrap::write_parsed_message;
using diting::dns_wire::wrap::write_question;
using diting::dns_wire::wrap::write_rdata;
using diting::dns_wire::wrap::write_resource_record;

NameWriter* as_name_writer(uint64_t handle) noexcept {
    return reinterpret_cast<NameWriter*>(handle);
}

MessageBuilder* as_message_builder(uint64_t handle) noexcept {
    return reinterpret_cast<MessageBuilder*>(handle);
}

void write_chain_target(Writer& out, const ChainTarget& target) {
    out.text(target.domain);
    out.u8(chain_kind_code(target.kind));
}

bool read_chain_target(Reader& in, ChainTarget& target) {
    const auto domain = in.text();
    const auto kind = in.u8();
    if (!domain.has_value() || !kind.has_value()) {
        return false;
    }
    const auto parsed = chain_kind_from_code(*kind);
    if (!parsed.has_value()) {
        return false;
    }
    target.domain = std::move(*domain);
    target.kind = *parsed;
    return true;
}

bool read_alias_target(Reader& in, AliasTarget& target) {
    const auto owner = in.text();
    const auto name = in.text();
    const auto kind = in.u8();
    const auto dname = in.boolean();
    if (!owner.has_value() || !name.has_value() || !kind.has_value() || !dname.has_value()) {
        return false;
    }
    const auto parsed = chain_kind_from_code(*kind);
    if (!parsed.has_value()) {
        return false;
    }
    target.owner = std::move(*owner);
    target.name = std::move(*name);
    target.kind = *parsed;
    target.dname = *dname;
    return true;
}

bool read_string_list(Reader& in, std::vector<std::string>& values) {
    size_t count = 0;
    if (!in.list(count, 4)) {
        return false;
    }
    values.clear();
    values.reserve(count);
    for (size_t index = 0; index < count; ++index) {
        auto value = in.text();
        if (!value.has_value()) {
            return false;
        }
        values.push_back(std::move(*value));
    }
    return true;
}

bool read_alias_targets(Reader& in, std::vector<AliasTarget>& values) {
    size_t count = 0;
    if (!in.list(count, 14)) {
        return false;
    }
    values.clear();
    values.reserve(count);
    for (size_t index = 0; index < count; ++index) {
        AliasTarget target;
        if (!read_alias_target(in, target)) {
            return false;
        }
        values.push_back(std::move(target));
    }
    return true;
}

void write_response_meta(Writer& out, const ResponseMeta& meta) {
    out.boolean(meta.truncated);
    out.u8(meta.rcode);
    out.u16(meta.answer_count);
    out.opt(meta.min_ttl, [](Writer& w, uint32_t value) { w.u32(value); });
    out.opt(meta.negative_ttl, [](Writer& w, uint32_t value) { w.u32(value); });
    out.list(meta.answer_ttl_offsets.size(), [&](Writer& w, size_t index) {
        w.u16(meta.answer_ttl_offsets[index]);
    });
    out.list(meta.authority_ttl_offsets.size(), [&](Writer& w, size_t index) {
        w.u16(meta.authority_ttl_offsets[index]);
    });
    out.list(meta.chain_targets.size(), [&](Writer& w, size_t index) {
        write_chain_target(w, meta.chain_targets[index]);
    });
    out.list(meta.ips.size(), [&](Writer& w, size_t index) { w.text(meta.ips[index]); });
    out.text(meta.resolved_ips);
    out.boolean(meta.blocked);
    out.boolean(meta.has_ipv6_hints);
}

void write_response_chain(Writer& out, const ResponseChain& chain) {
    out.list(chain.qnames.size(), [&](Writer& w, size_t index) { w.text(chain.qnames[index]); });
    out.list(chain.qtypes.size(), [&](Writer& w, size_t index) { w.u16(chain.qtypes[index]); });
    out.list(chain.targets.size(), [&](Writer& w, size_t index) {
        write_chain_target(w, chain.targets[index]);
    });
    out.list(chain.addrs.size(), [&](Writer& w, size_t index) { w.text(chain.addrs[index]); });
    out.boolean(chain.complete);
}

void write_record(Writer& out, const Record& record) {
    out.text(record.name);
    out.u16(record.rrtype);
    out.u16(record.class_);
    out.u32(record.ttl);
    out.bytes(record.rdata);
}

void write_question_key_value(Writer& out, const QuestionKey& key) {
    out.bytes(key.key);
    out.u64(static_cast<uint64_t>(key.name_len));
    out.u16(key.qtype);
    out.u16(key.qclass);
}

void write_svc_param(Writer& out, const SvcParam& param) {
    out.u16(param.key);
    out.bytes(param.value);
}

void write_opt_info(Writer& out, const OptInfo& info) {
    out.u16(info.udp_size);
    out.u8(info.ext_rcode);
    out.u8(info.version);
    out.boolean(info.do_bit);
    out.u16(info.z);
    out.list(info.options.size(), [&](Writer& w, size_t index) {
        write_edns_option(w, info.options[index]);
    });
}

void write_ecs(Writer& out, const EcsOption& option) {
    out.u16(option.family);
    out.u8(option.source_prefix);
    out.u8(option.scope_prefix);
    out.bytes(option.address);
}

uint32_t run(uint32_t opcode, Reader& in, Writer& writer) {
    switch (opcode) {
        case 0: {
            const auto wire = in.bytes();
            const auto offset = in.u64();
            if (!wire.has_value() || !offset.has_value() || !in.at_end()) {
                return 2;
            }
            const auto value = read_u16(*wire, static_cast<size_t>(*offset));
            writer.opt(value, [](Writer& w, uint16_t v) { w.u16(v); });
            return 0;
        }
        case 1: {
            const auto wire = in.bytes();
            const auto offset = in.u64();
            if (!wire.has_value() || !offset.has_value() || !in.at_end()) {
                return 2;
            }
            const auto value = read_u32(*wire, static_cast<size_t>(*offset));
            writer.opt(value, [](Writer& w, uint32_t v) { w.u32(v); });
            return 0;
        }
        case 2: {
            const auto wire = in.bytes();
            const auto offset = in.u64();
            if (!wire.has_value() || !offset.has_value() || !in.at_end()) {
                return 2;
            }
            const auto header = read_record_header(*wire, static_cast<size_t>(*offset));
            writer.optional(header.has_value(), [&](Writer& w) {
                w.u16(header->rrtype);
                w.u16(header->class_);
                w.u32(header->ttl);
                w.u64(static_cast<uint64_t>(header->rd_length));
            });
            return 0;
        }
        case 3: {
            const auto count = in.u16();
            const auto remaining = in.u64();
            const auto min_element = in.u64();
            if (!count.has_value() || !remaining.has_value() || !min_element.has_value() ||
                !in.at_end()) {
                return 2;
            }
            writer.u64(static_cast<uint64_t>(
                section_capacity(*count, static_cast<size_t>(*remaining),
                                 static_cast<size_t>(*min_element))));
            return 0;
        }
        case 4: {
            const auto wire = in.bytes();
            if (!wire.has_value() || !in.at_end()) {
                return 2;
            }
            const auto header = parse_header(*wire);
            writer.optional(header.has_value(), [&](Writer& w) {
                w.u16(header->id);
                w.u16(header->flags);
                w.u16(header->question_count);
                w.u16(header->answer_count);
                w.u16(header->authority_count);
                w.u16(header->additional_count);
            });
            return 0;
        }
        case 5: {
            const auto wire = in.bytes();
            const auto offset = in.u64();
            const auto strict = in.u8();
            if (!wire.has_value() || !offset.has_value() || !strict.has_value() || !in.at_end()) {
                return 2;
            }
            const auto parsed =
                parse_question(*wire, static_cast<size_t>(*offset), *strict != 0);
            writer.optional(parsed.has_value(), [&](Writer& w) {
                write_question(w, parsed->first);
                w.u64(static_cast<uint64_t>(parsed->second));
            });
            return 0;
        }
        case 6:
        case 7: {
            const auto wire = in.bytes();
            const auto start = in.u64();
            const auto limit = in.u64();
            if (!wire.has_value() || !start.has_value() || !limit.has_value() || !in.at_end()) {
                return 2;
            }
            const auto parsed = opcode == 6
                                    ? read_name(*wire, static_cast<size_t>(*start),
                                                static_cast<size_t>(*limit))
                                    : unpack_name(*wire, static_cast<size_t>(*start),
                                                  static_cast<size_t>(*limit));
            writer.optional(parsed.has_value(), [&](Writer& w) {
                w.text(parsed->first);
                w.u64(static_cast<uint64_t>(parsed->second));
            });
            return 0;
        }
        case 8:
        case 9: {
            const auto wire = in.bytes();
            const auto start = in.u64();
            if (!wire.has_value() || !start.has_value()) {
                return 2;
            }
            std::optional<size_t> skipped;
            if (opcode == 8) {
                const auto limit = in.u64();
                if (!limit.has_value() || !in.at_end()) {
                    return 2;
                }
                skipped = skip_name(*wire, static_cast<size_t>(*start),
                                    static_cast<size_t>(*limit));
            } else {
                if (!in.at_end()) {
                    return 2;
                }
                skipped = scan_name_wire(*wire, static_cast<size_t>(*start));
            }
            writer.opt(skipped, [](Writer& w, size_t v) { w.u64(static_cast<uint64_t>(v)); });
            return 0;
        }
        case 10: {
            const auto name = in.text();
            if (!name.has_value() || !in.at_end()) {
                return 2;
            }
            std::vector<uint8_t> wire;
            const bool ok = pack_name(*name, wire);
            writer.boolean(ok);
            writer.bytes(wire);
            return 0;
        }
        case 11: {
            const auto wire = in.bytes();
            if (!wire.has_value() || !in.at_end()) {
                return 2;
            }
            const auto records = parse_answer_records(*wire);
            writer.optional(records.has_value(), [&](Writer& w) {
                w.list(records->size(), [&](Writer& item, size_t index) {
                    write_record(item, (*records)[index]);
                });
            });
            return 0;
        }
        case 12: {
            const auto wire = in.bytes();
            if (!wire.has_value() || !in.at_end()) {
                return 2;
            }
            const auto meta = parse_response(*wire);
            writer.optional(meta.has_value(),
                            [&](Writer& w) { write_response_meta(w, *meta); });
            return 0;
        }
        case 13: {
            const auto wire = in.bytes();
            size_t count = 0;
            if (!wire.has_value() || !in.list(count, 2)) {
                return 2;
            }
            std::vector<uint16_t> offsets;
            offsets.reserve(count);
            for (size_t index = 0; index < count; ++index) {
                const auto offset = in.u16();
                if (!offset.has_value()) {
                    return 2;
                }
                offsets.push_back(*offset);
            }
            const auto query_id = in.u16();
            const auto ttl = in.u32();
            if (!query_id.has_value() || !ttl.has_value() || !in.at_end()) {
                return 2;
            }
            const auto patched = patch_response(*wire, offsets, *query_id, *ttl);
            writer.opt(patched, [](Writer& w, const std::vector<uint8_t>& bytes) {
                w.bytes(bytes);
            });
            return 0;
        }
        case 14:
        case 15: {
            const auto bytes = in.bytes();
            if (!bytes.has_value() || !in.at_end()) {
                return 2;
            }
            if (opcode == 14) {
                if (bytes->size() != 4) {
                    return 2;
                }
                writer.text(format_ipv4(*bytes));
            } else {
                if (bytes->size() != 16) {
                    return 2;
                }
                writer.text(format_ipv6(*bytes));
            }
            return 0;
        }
        case 16: {
            const auto wire = in.bytes();
            if (!wire.has_value() || !in.at_end()) {
                return 2;
            }
            const auto chain = response_chain(*wire);
            writer.optional(chain.has_value(),
                            [&](Writer& w) { write_response_chain(w, *chain); });
            return 0;
        }
        case 17: {
            const auto bytes = in.bytes();
            if (!bytes.has_value() || !in.at_end()) {
                return 2;
            }
            const auto names = ech_public_names(*bytes);
            writer.list(names.size(),
                        [&](Writer& w, size_t index) { w.text(names[index]); });
            return 0;
        }
        case 18: {
            const auto wire = in.bytes();
            if (!wire.has_value() || !in.at_end()) {
                return 2;
            }
            const auto key = question_key(*wire);
            writer.optional(key.has_value(),
                            [&](Writer& w) { write_question_key_value(w, *key); });
            return 0;
        }
        case 19: {
            const auto wire = in.bytes();
            const auto key_cap = in.u64();
            if (!wire.has_value() || !key_cap.has_value() || !in.at_end()) {
                return 2;
            }
            std::vector<uint8_t> buffer(static_cast<size_t>(*key_cap), 0);
            const auto parts = write_question_key(*wire, buffer);
            writer.optional(parts.has_value(), [&](Writer& w) {
                w.u64(static_cast<uint64_t>(parts->key_len));
                w.u64(static_cast<uint64_t>(parts->name_len));
                w.u16(parts->qtype);
                w.u16(parts->qclass);
                w.bytes(std::span<const uint8_t>(buffer.data(), parts->key_len));
            });
            return 0;
        }
        case 20: {
            const auto wire = in.bytes();
            if (!wire.has_value() || !in.at_end()) {
                return 2;
            }
            const auto info = parse_opt(*wire);
            writer.optional(info.has_value(), [&](Writer& w) { write_opt_info(w, *info); });
            return 0;
        }
        case 21:
        case 22: {
            const auto message = in.bytes();
            const auto parameter = in.u64();
            if (!message.has_value() || !parameter.has_value() || !in.at_end()) {
                return 2;
            }
            std::vector<uint8_t> data(message->begin(), message->end());
            const bool changed =
                opcode == 21 ? pad_to_block(data, static_cast<size_t>(*parameter))
                             : truncate_udp(data, static_cast<size_t>(*parameter));
            writer.boolean(changed);
            writer.bytes(data);
            return 0;
        }
        case 23: {
            const auto wire = in.bytes();
            const auto start = in.u64();
            const auto rdlength = in.u64();
            const auto rtype = in.u16();
            if (!wire.has_value() || !start.has_value() || !rdlength.has_value() ||
                !rtype.has_value() || !in.at_end()) {
                return 2;
            }
            const auto rdata = parse_rdata(*wire, static_cast<size_t>(*start),
                                           static_cast<size_t>(*rdlength), *rtype);
            writer.optional(rdata.has_value(),
                            [&](Writer& w) { write_rdata(w, *rdata); });
            return 0;
        }
        case 24: {
            const auto bytes = in.bytes();
            if (!bytes.has_value() || !in.at_end()) {
                return 2;
            }
            const auto params = decode_svc_params(*bytes);
            writer.optional(params.has_value(), [&](Writer& w) {
                w.list(params->size(), [&](Writer& item, size_t index) {
                    write_svc_param(item, (*params)[index]);
                });
            });
            return 0;
        }
        case 25: {
            RData rdata;
            if (!read_rdata(in, rdata)) {
                return 2;
            }
            const auto handle = in.u64();
            const auto base_len = in.u64();
            if (!handle.has_value() || !base_len.has_value() || *handle == 0 || !in.at_end()) {
                return 2;
            }
            std::vector<uint8_t> out(static_cast<size_t>(*base_len), 0);
            const bool ok = rdata.encode(*as_name_writer(*handle), out);
            writer.boolean(ok);
            writer.bytes(std::span<const uint8_t>(out.data() + static_cast<size_t>(*base_len),
                                                  out.size() - static_cast<size_t>(*base_len)));
            return 0;
        }
        case 26: {
            if (!in.at_end()) {
                return 2;
            }
            writer.u64(reinterpret_cast<uint64_t>(new NameWriter()));
            return 0;
        }
        case 27: {
            const auto handle = in.u64();
            if (!handle.has_value() || !in.at_end()) {
                return 2;
            }
            delete as_name_writer(*handle);
            return 0;
        }
        case 28: {
            const auto handle = in.u64();
            if (!handle.has_value() || *handle == 0 || !in.at_end()) {
                return 2;
            }
            as_name_writer(*handle)->clear();
            return 0;
        }
        case 29: {
            const auto handle = in.u64();
            const auto base_len = in.u64();
            const auto name = in.text();
            if (!handle.has_value() || *handle == 0 || !base_len.has_value() ||
                !name.has_value() || !in.at_end()) {
                return 2;
            }
            std::vector<uint8_t> out(static_cast<size_t>(*base_len), 0);
            const bool ok = as_name_writer(*handle)->write_name(out, *name);
            writer.boolean(ok);
            writer.bytes(std::span<const uint8_t>(out.data() + static_cast<size_t>(*base_len),
                                                  out.size() - static_cast<size_t>(*base_len)));
            return 0;
        }
        case 30: {
            const auto handle = in.u64();
            if (!handle.has_value() || *handle == 0 || !in.at_end()) {
                return 2;
            }
            auto* copy = new NameWriter(*as_name_writer(*handle));
            writer.u64(reinterpret_cast<uint64_t>(copy));
            return 0;
        }
        case 31: {
            const auto handle = in.u64();
            if (!handle.has_value() || *handle == 0 || !in.at_end()) {
                return 2;
            }
            const auto& offsets = as_name_writer(*handle)->offsets();
            writer.u32(static_cast<uint32_t>(offsets.size()));
            for (const auto& [key, offset] : offsets) {
                writer.bytes(std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t*>(key.data()), key.size()));
                writer.u16(offset);
            }
            return 0;
        }
        case 32: {
            const auto base_len = in.u64();
            const auto name = in.text();
            if (!base_len.has_value() || !name.has_value() || !in.at_end()) {
                return 2;
            }
            std::vector<uint8_t> out(static_cast<size_t>(*base_len), 0);
            const bool ok = encode_name(out, *name);
            writer.boolean(ok);
            writer.bytes(std::span<const uint8_t>(out.data() + static_cast<size_t>(*base_len),
                                                  out.size() - static_cast<size_t>(*base_len)));
            return 0;
        }
        case 33: {
            OptBuilder opt;
            if (!read_opt_builder(in, opt)) {
                return 2;
            }
            const auto base_len = in.u64();
            if (!base_len.has_value() || !in.at_end()) {
                return 2;
            }
            std::vector<uint8_t> out(static_cast<size_t>(*base_len), 0);
            const bool ok = opt.encode(out);
            writer.boolean(ok);
            writer.bytes(std::span<const uint8_t>(out.data() + static_cast<size_t>(*base_len),
                                                  out.size() - static_cast<size_t>(*base_len)));
            return 0;
        }
        case 34: {
            EdnsOption option;
            if (!read_edns_option(in, option)) {
                return 2;
            }
            const auto base_len = in.u64();
            if (!base_len.has_value() || !in.at_end()) {
                return 2;
            }
            std::vector<uint8_t> out(static_cast<size_t>(*base_len), 0);
            const bool ok = option.encode(out);
            writer.boolean(ok);
            writer.bytes(std::span<const uint8_t>(out.data() + static_cast<size_t>(*base_len),
                                                  out.size() - static_cast<size_t>(*base_len)));
            return 0;
        }
        case 35: {
            const auto name = in.text();
            const auto qtype = in.u16();
            const auto qclass = in.u16();
            if (!name.has_value() || !qtype.has_value() || !qclass.has_value() || !in.at_end()) {
                return 2;
            }
            auto* builder = new MessageBuilder(MessageBuilder::query(*name, *qtype, *qclass));
            writer.u64(reinterpret_cast<uint64_t>(builder));
            return 0;
        }
        case 36: {
            const auto wire = in.bytes();
            if (!wire.has_value() || !in.at_end()) {
                return 2;
            }
            const auto builder = MessageBuilder::reply_to(*wire);
            writer.optional(builder.has_value(), [&](Writer& w) {
                auto* copy = new MessageBuilder(*builder);
                w.u64(reinterpret_cast<uint64_t>(copy));
            });
            return 0;
        }
        case 37: {
            const auto handle = in.u64();
            if (!handle.has_value() || !in.at_end()) {
                return 2;
            }
            delete as_message_builder(*handle);
            return 0;
        }
        case 38: {
            const auto handle = in.u64();
            if (!handle.has_value() || *handle == 0 || !in.at_end()) {
                return 2;
            }
            auto* copy = new MessageBuilder(*as_message_builder(*handle));
            writer.u64(reinterpret_cast<uint64_t>(copy));
            return 0;
        }
        case 39:
        case 40:
        case 41:
        case 42:
        case 43:
        case 44:
        case 45:
        case 46:
        case 51: {
            const auto handle = in.u64();
            if (!handle.has_value() || *handle == 0) {
                return 2;
            }
            auto* builder = as_message_builder(*handle);
            switch (opcode) {
                case 39: {
                    const auto value = in.u16();
                    if (!value.has_value()) {
                        return 2;
                    }
                    builder->set_id(*value);
                    break;
                }
                case 40: {
                    const auto value = in.u8();
                    if (!value.has_value()) {
                        return 2;
                    }
                    builder->set_rcode(*value);
                    break;
                }
                case 41:
                case 42:
                case 43:
                case 44:
                case 45:
                case 46: {
                    const auto value = in.boolean();
                    if (!value.has_value()) {
                        return 2;
                    }
                    if (opcode == 41) {
                        builder->set_authoritative(*value);
                    } else if (opcode == 42) {
                        builder->set_recursion_available(*value);
                    } else if (opcode == 43) {
                        builder->set_truncated(*value);
                    } else if (opcode == 44) {
                        builder->set_recursion_desired(*value);
                    } else if (opcode == 45) {
                        builder->set_authentic_data(*value);
                    } else {
                        builder->set_checking_disabled(*value);
                    }
                    break;
                }
                default:
                    builder->clear_opt();
                    break;
            }
            if (!in.at_end()) {
                return 2;
            }
            return 0;
        }
        case 47:
        case 48:
        case 49: {
            const auto handle = in.u64();
            if (!handle.has_value() || *handle == 0) {
                return 2;
            }
            ResourceRecord record;
            if (!read_resource_record(in, record) || !in.at_end()) {
                return 2;
            }
            auto* builder = as_message_builder(*handle);
            if (opcode == 47) {
                builder->push_answer(std::move(record));
            } else if (opcode == 48) {
                builder->push_authority(std::move(record));
            } else {
                builder->push_additional(std::move(record));
            }
            return 0;
        }
        case 50: {
            const auto handle = in.u64();
            if (!handle.has_value() || *handle == 0) {
                return 2;
            }
            OptBuilder opt;
            if (!read_opt_builder(in, opt) || !in.at_end()) {
                return 2;
            }
            as_message_builder(*handle)->with_opt(std::move(opt));
            return 0;
        }
        case 52: {
            const auto handle = in.u64();
            if (!handle.has_value() || *handle == 0 || !in.at_end()) {
                return 2;
            }
            const auto wire = as_message_builder(*handle)->finish();
            writer.opt(wire, [](Writer& w, const std::vector<uint8_t>& bytes) {
                w.bytes(bytes);
            });
            return 0;
        }
        case 53: {
            const auto wire = in.bytes();
            if (!wire.has_value() || !in.at_end()) {
                return 2;
            }
            const auto parsed = ParsedMessage::parse(*wire);
            writer.optional(parsed.has_value(),
                            [&](Writer& w) { write_parsed_message(w, *parsed); });
            return 0;
        }
        case 54: {
            ParsedMessage message;
            if (!read_parsed_message(in, message) || !in.at_end()) {
                return 2;
            }
            const auto wire = message.to_wire();
            writer.opt(wire, [](Writer& w, const std::vector<uint8_t>& bytes) {
                w.bytes(bytes);
            });
            return 0;
        }
        case 55: {
            ParsedMessage message;
            if (!read_parsed_message(in, message)) {
                return 2;
            }
            const auto max = in.u64();
            if (!max.has_value() || !in.at_end()) {
                return 2;
            }
            const bool changed = message.truncate_to(static_cast<size_t>(*max));
            writer.boolean(changed);
            write_parsed_message(writer, message);
            return 0;
        }
        case 56: {
            const auto family = in.u8();
            const auto octets = in.bytes();
            const auto source = in.u8();
            const auto scope = in.u8();
            if (!family.has_value() || !octets.has_value() || !source.has_value() ||
                !scope.has_value() || !in.at_end()) {
                return 2;
            }
            Address address;
            if (*family == 1) {
                if (octets->size() != 4) {
                    return 2;
                }
                V4 v4;
                for (size_t index = 0; index < 4; ++index) {
                    v4.octets[index] = (*octets)[index];
                }
                address = v4;
            } else if (*family == 2) {
                if (octets->size() != 16) {
                    return 2;
                }
                V6 v6;
                for (size_t index = 0; index < 16; ++index) {
                    v6.octets[index] = (*octets)[index];
                }
                address = v6;
            } else {
                return 2;
            }
            write_ecs(writer, EcsOption::from_ip(address, *source, *scope));
            return 0;
        }
        case 57: {
            size_t count = 0;
            if (!in.list(count, 4)) {
                return 2;
            }
            std::vector<std::string> protocols;
            protocols.reserve(count);
            for (size_t index = 0; index < count; ++index) {
                auto protocol = in.text();
                if (!protocol.has_value()) {
                    return 2;
                }
                protocols.push_back(std::move(*protocol));
            }
            if (!in.at_end()) {
                return 2;
            }
            std::vector<std::string_view> views;
            views.reserve(protocols.size());
            for (const auto& protocol : protocols) {
                views.emplace_back(protocol);
            }
            const auto param = SvcParam::alpn(views);
            if (param.has_value()) {
                writer.u8(0);
                write_svc_param(writer, *param);
            } else {
                size_t bad = 0;
                for (const auto& protocol : protocols) {
                    if (protocol.empty() || protocol.size() > 255) {
                        bad = protocol.size();
                        break;
                    }
                }
                writer.u8(1);
                writer.u64(static_cast<uint64_t>(bad));
            }
            return 0;
        }
        case 58: {
            const auto id = in.u16();
            const auto flags = in.u16();
            if (!id.has_value() || !flags.has_value()) {
                return 2;
            }
            auto read_questions = [&](std::vector<Question>& values) -> bool {
                size_t count = 0;
                if (!in.list(count, 8)) {
                    return false;
                }
                values.clear();
                values.reserve(count);
                for (size_t index = 0; index < count; ++index) {
                    Question question;
                    if (!read_question(in, question)) {
                        return false;
                    }
                    values.push_back(std::move(question));
                }
                return true;
            };
            auto read_records = [&](std::vector<ResourceRecord>& values) -> bool {
                size_t count = 0;
                if (!in.list(count, 9)) {
                    return false;
                }
                values.clear();
                values.reserve(count);
                for (size_t index = 0; index < count; ++index) {
                    ResourceRecord record;
                    if (!read_resource_record(in, record)) {
                        return false;
                    }
                    values.push_back(std::move(record));
                }
                return true;
            };
            std::vector<Question> questions;
            std::vector<ResourceRecord> answers;
            std::vector<ResourceRecord> authorities;
            std::vector<ResourceRecord> additionals;
            if (!read_questions(questions) || !read_records(answers) ||
                !read_records(authorities) || !read_records(additionals)) {
                return 2;
            }
            std::optional<OptBuilder> opt;
            bool present = false;
            if (!in.optional(present, [&](Reader& reader) {
                    OptBuilder value;
                    if (!read_opt_builder(reader, value)) {
                        return false;
                    }
                    opt = std::move(value);
                    return true;
                })) {
                return 2;
            }
            if (!in.at_end()) {
                return 2;
            }
            detail::MessageSections sections;
            sections.id = *id;
            sections.flags = *flags;
            sections.questions = questions;
            sections.answers = answers;
            sections.authorities = authorities;
            sections.additionals = additionals;
            sections.opt = opt.has_value() ? &*opt : nullptr;
            const auto wire = detail::encode_message(sections);
            writer.opt(wire, [](Writer& w, const std::vector<uint8_t>& bytes) {
                w.bytes(bytes);
            });
            return 0;
        }
        case 59:
        case 60: {
            std::vector<std::string> qnames;
            if (!read_string_list(in, qnames)) {
                return 2;
            }
            std::vector<AliasTarget> targets;
            if (!read_alias_targets(in, targets) || !in.at_end()) {
                return 2;
            }
            if (opcode == 59) {
                const auto names = reachable_names(qnames, targets);
                writer.list(names.size(), [&](Writer& w, size_t index) {
                    w.text(names[index]);
                });
            } else {
                const auto reachable = reachable_targets(qnames, targets);
                writer.list(reachable.size(), [&](Writer& w, size_t index) {
                    write_chain_target(w, reachable[index]);
                });
            }
            return 0;
        }
        default:
            return 1;
    }
}

}  // namespace

extern "C" {

uint32_t diting_cpp_dns_call(uint32_t opcode, const uint8_t* input, size_t input_len,
                             uint8_t** out, size_t* out_len) noexcept {
    if (out == nullptr || out_len == nullptr || (input == nullptr && input_len != 0)) {
        return 1;
    }
    try {
        const std::span<const uint8_t> data =
            input_len == 0 ? std::span<const uint8_t>{} : std::span<const uint8_t>{input, input_len};
        Reader in(data);
        Writer writer;
        const uint32_t status = run(opcode, in, writer);
        if (status != 0) {
            return status;
        }
        return diting::ffi::wrap::finish(std::move(writer.data), out, out_len);
    } catch (...) {
        return 3;
    }
}

}
