#include "proto.hpp"
#include "proto/bytes.hpp"
#include <cstdint>

namespace proto {

namespace {

bool in(std::uint8_t b, std::uint8_t lo, std::uint8_t hi) {
    return b >= lo && b <= hi;
}

}   // namespace

bool is_valid_utf8(std::span<const std::uint8_t> bytes) {
    std::uint8_t lo = 0, hi = 0;
    std::size_t need = 0;
    std::size_t i = 0;
    while (i < bytes.size()) {
        std::uint8_t b0 = bytes[i];
        if (b0 < 0x80) { ++i; continue; }
        else if (b0 >= 0xC2 && b0 <= 0xDF) { need = 2; lo = 0x80; hi = 0xBF; }
        else if (b0 == 0xE0)               { need = 3; lo = 0xA0; hi = 0xBF; }
        else if (b0 == 0xED)               { need = 3; lo = 0x80; hi = 0x9F; }
        else if (b0 >= 0xE1 && b0 <= 0xEF) { need = 3; lo = 0x80; hi = 0xBF; }
        else if (b0 == 0xF0)               { need = 4; lo = 0x90; hi = 0xBF; }
        else if (b0 == 0xF4)               { need = 4; lo = 0x80; hi = 0x8F; }
        else if (b0 >= 0xF1 && b0 <= 0xF3) { need = 4; lo = 0x80; hi = 0xBF; }
        else { return false; }

        if (bytes.size() - i < need) { return false; }
        if (!in(bytes[i+1], lo, hi)) { return false; }
        for (std::size_t k = 2; k < need; k++) {
            if (!in(bytes[i+k], 0x80, 0xBF)) { return false; }
        }
        i += need;
    }
    return true;
}

Error parse_roster(std::span<const std::uint8_t> payload,
                    std::vector<RosterEntry>& r) {
    if (payload.empty()) return Error::too_short;
    std::size_t count = payload[0];
    if (count > max_roster_clients) return Error::too_many;

    std::vector<RosterEntry> tmp;
    tmp.reserve(count);

    std::size_t pos = 1;
    for (std::size_t i = 0; i < count; i++) {
        RosterEntry entry;
        if (payload.size() - pos < 4) return Error::too_short;

        entry.id    = get_u16(payload.subspan(pos, 2));
        entry.room  = payload[pos + 2];
        std::size_t name_len = static_cast<size_t>(payload[pos + 3]);

        if (name_len < 1 || name_len > max_name_len) return Error::bad_name;
        if (payload.size() - (pos + 4) < name_len)   return Error::too_short;

        std::span<const std::uint8_t> bytes = payload.subspan(pos + 4, name_len);
        if (!is_valid_utf8(bytes)) return Error::bad_name;

        entry.name.assign(bytes.begin(), bytes.end());
        tmp.push_back(std::move(entry));
        pos += 4 + name_len;
    }
    if (pos != payload.size()) return Error::too_long;

    r = std::move(tmp);
    return Error::ok;
}


}
