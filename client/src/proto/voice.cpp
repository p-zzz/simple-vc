#include "proto.hpp"
#include "proto/bytes.hpp"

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

}
