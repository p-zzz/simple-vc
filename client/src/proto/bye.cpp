#include "proto.hpp"

proto::Error proto::parse_bye(std::span<const std::uint8_t> payload) {
    if (payload.size() > 0) return proto::Error::too_long;
    return proto::Error::ok;
}
