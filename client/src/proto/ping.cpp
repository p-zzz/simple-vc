#include "proto.hpp"
#include "proto/bytes.hpp"


namespace proto {

Error parse_ping(std::span<const std::uint8_t> payload, Ping& out) {
    if (payload.size() < ping_len) return Error::too_short;
    if (payload.size() > ping_len) return Error::too_long;
    out.token = get_u32(payload.subspan(0, 4));
    out.room  = payload[4];
    return Error::ok;
}

Error parse_pong(std::span<const std::uint8_t> payload, Pong& out) {
    if (payload.size() < pong_len) return Error::too_short;
    if (payload.size() > pong_len) return Error::too_long;
    out.token = get_u32(payload.subspan(0, 4));
    return Error::ok;
}

std::size_t append_ping(std::span<std::uint8_t> dst, const Ping& p) {
    assert(dst.size() >= ping_len);
    put_u32(dst, p.token);
    dst[4] = p.room;
    return dst.size();
}

std::size_t append_pong(std::span<std::uint8_t> dst, const Pong& p) {
    assert(dst.size() >= pong_len);
    put_u32(dst, p.token);
    return dst.size();
}

}
