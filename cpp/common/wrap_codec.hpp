#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace diting::ffi::wrap {

class Writer {
public:
    std::vector<uint8_t> data;

    void u8(uint8_t value) { data.push_back(value); }
    void boolean(bool value) { u8(value ? 1 : 0); }

    void u16(uint16_t value) {
        data.push_back(static_cast<uint8_t>(value & 0xff));
        data.push_back(static_cast<uint8_t>(value >> 8));
    }

    void u32(uint32_t value) {
        for (int shift = 0; shift < 32; shift += 8) {
            data.push_back(static_cast<uint8_t>((value >> shift) & 0xff));
        }
    }

    void u64(uint64_t value) {
        for (int shift = 0; shift < 64; shift += 8) {
            data.push_back(static_cast<uint8_t>((value >> shift) & 0xff));
        }
    }

    void i64(int64_t value) { u64(static_cast<uint64_t>(value)); }

    void bytes(std::span<const uint8_t> value) {
        u32(static_cast<uint32_t>(value.size()));
        data.insert(data.end(), value.begin(), value.end());
    }

    void text(std::string_view value) {
        bytes(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(value.data()),
                                       value.size()));
    }

    template <typename F>
    void optional(bool present, F&& write_value) {
        u8(present ? 1 : 0);
        if (present) {
            write_value(*this);
        }
    }

    template <typename T, typename F>
    void opt(const std::optional<T>& value, F&& write_value) {
        optional(value.has_value(), [&](Writer& out) { write_value(out, *value); });
    }

    template <typename F>
    void list(size_t count, F&& write_item) {
        u32(static_cast<uint32_t>(count));
        for (size_t index = 0; index < count; ++index) {
            write_item(*this, index);
        }
    }
};

class Reader {
public:
    explicit Reader(std::span<const uint8_t> data) : data_(data) {}

    bool at_end() const noexcept { return position_ == data_.size(); }

    std::optional<std::span<const uint8_t>> take(size_t length) {
        if (length > data_.size() - position_) {
            return std::nullopt;
        }
        const auto slice = data_.subspan(position_, length);
        position_ += length;
        return slice;
    }

    std::optional<uint8_t> u8() {
        const auto slice = take(1);
        if (!slice.has_value()) {
            return std::nullopt;
        }
        return (*slice)[0];
    }

    std::optional<bool> boolean() {
        const auto value = u8();
        if (!value.has_value() || *value > 1) {
            return std::nullopt;
        }
        return *value != 0;
    }

    std::optional<uint16_t> u16() {
        const auto slice = take(2);
        if (!slice.has_value()) {
            return std::nullopt;
        }
        return static_cast<uint16_t>((*slice)[0]) |
               static_cast<uint16_t>(static_cast<uint16_t>((*slice)[1]) << 8);
    }

    std::optional<uint32_t> u32() {
        const auto slice = take(4);
        if (!slice.has_value()) {
            return std::nullopt;
        }
        return static_cast<uint32_t>((*slice)[0]) |
               (static_cast<uint32_t>((*slice)[1]) << 8) |
               (static_cast<uint32_t>((*slice)[2]) << 16) |
               (static_cast<uint32_t>((*slice)[3]) << 24);
    }

    std::optional<uint64_t> u64() {
        const auto slice = take(8);
        if (!slice.has_value()) {
            return std::nullopt;
        }
        uint64_t value = 0;
        for (size_t index = 0; index < 8; ++index) {
            value |= static_cast<uint64_t>((*slice)[index]) << (index * 8);
        }
        return value;
    }

    std::optional<int64_t> i64() {
        const auto value = u64();
        if (!value.has_value()) {
            return std::nullopt;
        }
        return static_cast<int64_t>(*value);
    }

    std::optional<std::span<const uint8_t>> bytes() {
        const auto length = u32();
        if (!length.has_value()) {
            return std::nullopt;
        }
        return take(*length);
    }

    std::optional<std::string> text() {
        const auto slice = bytes();
        if (!slice.has_value()) {
            return std::nullopt;
        }
        return std::string(reinterpret_cast<const char*>(slice->data()), slice->size());
    }

    template <typename F>
    bool optional(bool& present, F&& read_value) {
        const auto tag = u8();
        if (!tag.has_value() || *tag > 1) {
            return false;
        }
        present = *tag != 0;
        return present ? read_value(*this) : true;
    }

    template <typename T, typename F>
    bool opt(std::optional<T>& out, F&& read_value) {
        bool present = false;
        if (!optional(present, [&](Reader& in) {
                T value;
                if (!read_value(in, value)) {
                    return false;
                }
                out = std::move(value);
                return true;
            })) {
            return false;
        }
        if (!present) {
            out.reset();
        }
        return true;
    }

    bool list(size_t& count, size_t min_stride = 1) {
        const auto raw = u32();
        if (!raw.has_value()) {
            return false;
        }
        const size_t value = *raw;
        if (value > 10'000'000) {
            return false;
        }
        if (min_stride != 0) {
            const size_t remaining = data_.size() - position_;
            if (value > remaining / min_stride) {
                return false;
            }
        }
        count = value;
        return true;
    }

private:
    std::span<const uint8_t> data_;
    size_t position_ = 0;
};

}  // namespace diting::ffi::wrap
