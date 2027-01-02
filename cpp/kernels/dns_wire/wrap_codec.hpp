#pragma once

#include "common/wrap_codec.hpp"
#include "kernels/dns_wire/dns_wire.hpp"

namespace diting::dns_wire::wrap {

using diting::ffi::wrap::Reader;
using diting::ffi::wrap::Writer;

void write_rdata(Writer& out, const RData& value);
bool read_rdata(Reader& in, RData& value);

void write_edns_option(Writer& out, const EdnsOption& value);
bool read_edns_option(Reader& in, EdnsOption& value);

void write_opt_builder(Writer& out, const OptBuilder& value);
bool read_opt_builder(Reader& in, OptBuilder& value);

void write_question(Writer& out, const Question& value);
bool read_question(Reader& in, Question& value);

void write_resource_record(Writer& out, const ResourceRecord& value);
bool read_resource_record(Reader& in, ResourceRecord& value);

void write_parsed_message(Writer& out, const ParsedMessage& value);
bool read_parsed_message(Reader& in, ParsedMessage& value);

}  // namespace diting::dns_wire::wrap
