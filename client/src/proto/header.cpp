#include "proto.hpp"
#include "bytes.hpp"

namespace proto {

 Error parse_header(std::span<const std::uint8_t> pkt,
                    Header& out,
                    std::span<const std::uint8_t>& rest) {
    if (pkt.size() < min_session_len) return Error::too_short;
    if (pkt.size() > max_datagram) return Error::too_long;
    if (pkt[0] < first_session_type) return Error::not_session;

    out.type    = static_cast<Type>(pkt[0]);
    out.id      = get_u16(pkt.subspan(1, 2));
    out.counter = get_u64(pkt.subspan(3, 8));
    rest = pkt.subspan(header_len);

    return Error::ok;
}

std::size_t put_header(std::span<std::uint8_t> dst, const Header& h) {
    assert(dst.size() >= header_len);
    dst[0] = static_cast<std::uint8_t>(h.type);
    put_u16(dst.subspan(1), h.id);
    put_u64(dst.subspan(3), h.counter);
    return header_len;
}

}
