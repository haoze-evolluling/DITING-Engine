#include "kernels/name/name.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

#include "common/wrap_codec.hpp"
#include "common/wrap_ffi.hpp"

namespace {

using diting::ffi::wrap::Reader;
using diting::ffi::wrap::Writer;

void write_optional_text(Writer& out, const std::optional<std::string>& value) {
    out.opt(value, [](Writer& writer, const std::string& text) { writer.text(text); });
}

}  // namespace

extern "C" {

uint32_t diting_cpp_name_call(uint32_t opcode, const uint8_t* input, size_t input_len,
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
                const auto text = in.text();
                if (!text.has_value() || !in.at_end()) {
                    return 2;
                }
                writer.boolean(diting::name::valid_parsed_name(*text));
                break;
            }
            case 1: {
                const auto byte = in.u8();
                if (!byte.has_value() || !in.at_end()) {
                    return 2;
                }
                writer.u8(diting::name::dns_label_class(*byte));
                break;
            }
            case 2: {
                const auto text = in.text();
                if (!text.has_value() || !in.at_end()) {
                    return 2;
                }
                writer.boolean(diting::name::is_ech_public_name(*text));
                break;
            }
            case 3:
            case 4:
            case 5: {
                const auto bytes = in.bytes();
                if (!bytes.has_value() || !in.at_end()) {
                    return 2;
                }
                if (opcode == 3) {
                    write_optional_text(writer, diting::name::to_punycode_name(*bytes));
                } else if (opcode == 4) {
                    write_optional_text(writer, diting::name::clean_validated_name(*bytes));
                } else {
                    write_optional_text(writer, diting::name::clean_server_name(*bytes));
                }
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
