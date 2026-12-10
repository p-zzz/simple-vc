#include "proto/name.hpp"

#include <cstdint>
#include <span>

#include "proto/proto.hpp"

namespace proto {

namespace {

// Decodes the code point that starts at s[i] and stores its length in len.
// Only called on text that is_valid_utf8 already accepted.
char32_t decode_at(std::string_view s, std::size_t i, std::size_t& len) {
    auto b = [&](std::size_t k) { return static_cast<char32_t>(static_cast<unsigned char>(s[i + k])); };
    char32_t c = b(0);
    if (c < 0x80) { len = 1; return c; }
    if (c < 0xE0) { len = 2; return ((c & 0x1F) << 6) | (b(1) & 0x3F); }
    if (c < 0xF0) { len = 3; return ((c & 0x0F) << 12) | ((b(1) & 0x3F) << 6) | (b(2) & 0x3F); }
    len = 4;
    return ((c & 0x07) << 18) | ((b(1) & 0x3F) << 12) | ((b(2) & 0x3F) << 6) | (b(3) & 0x3F);
}

// Go's unicode.IsControl: the C0 and C1 control ranges.
bool is_control(char32_t c) {
    return c < 0x20 || (c >= 0x7F && c <= 0x9F);
}

// Go's unicode.IsSpace (what strings.TrimSpace removes on the server).
bool is_space(char32_t c) {
    switch (c) {
        case '\t': case '\n': case '\v': case '\f': case '\r': case ' ':
        case 0x85: case 0xA0: case 0x1680: case 0x2028: case 0x2029:
        case 0x202F: case 0x205F: case 0x3000:
            return true;
    }
    return c >= 0x2000 && c <= 0x200A;
}

}   // namespace

NameError check_name(std::string_view name) {
    if (name.empty()) return NameError::empty;
    if (name.size() > max_name_len) return NameError::too_long;
    auto bytes = std::span(reinterpret_cast<const std::uint8_t*>(name.data()), name.size());
    if (!is_valid_utf8(bytes)) return NameError::not_utf8;

    char32_t first = 0, last = 0;
    for (std::size_t i = 0, len = 0; i < name.size(); i += len) {
        char32_t c = decode_at(name, i, len);
        if (is_control(c)) return NameError::control_char;
        if (i == 0) first = c;
        last = c;
    }
    if (is_space(first) || is_space(last)) return NameError::edge_space;
    return NameError::ok;
}

const char* name_error_text(NameError e) {
    switch (e) {
        case NameError::ok:           return "ok";
        case NameError::empty:        return "The name is empty.";
        case NameError::too_long:     return "The name is too long (at most 32 bytes; accents and emoji take more than one).";
        case NameError::not_utf8:     return "The name is not valid UTF-8 text.";
        case NameError::control_char: return "The name contains a control character.";
        case NameError::edge_space:   return "The name starts or ends with a space.";
    }
    return "?";
}

}   // namespace proto
