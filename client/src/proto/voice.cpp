#include "proto.hpp"
#include "proto/bytes.hpp"

#include <algorithm>

namespace proto {

proto::Error parse_voice(std::span<const std::uint8_t> payload, proto::Voice& out) {
    if (payload.size() < proto::voice_header_len) {
        return proto::Error::too_short;
    }
    out.seq   = proto::get_u16(payload.subspan(0, 2));
    out.flags = static_cast<std::uint8_t>(payload[2]);
    out.opus  = payload.subspan(proto::voice_header_len);

    if (out.opus.empty() && (out.flags & proto::flag_end) == 0) {
        return proto::Error::empty_frame;
    }
    return proto::Error::ok;
}

std::size_t write_voice(std::span<std::uint8_t> dst, const Voice& v) {
    std::size_t n = voice_header_len + v.opus.size();
    if (dst.size() < n) return 0;
    put_u16(dst, v.seq);
    dst[2] = v.flags;
    std::copy(v.opus.begin(), v.opus.end(), dst.begin() + voice_header_len);
    return n;
}

}
