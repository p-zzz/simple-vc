#pragma once

#include <cstdint>
#include <cassert>
#include <span>

namespace proto {

inline std::uint16_t get_u16(std::span<const std::uint8_t> b) {
    assert(b.size() >= 2);
    return static_cast<std::uint16_t>((b[0] << 8) | b[1]);
}

inline std::uint32_t get_u32(std::span<const std::uint8_t> b) {
    assert(b.size() >= 4);
    auto u = [&](int i) { return static_cast<std::uint32_t>(b[i]); };
    return ((u(0) << 24) | (u(1) << 16) | (u(2) << 8) | u(3));
}

inline std::uint64_t get_u64(std::span<const std::uint8_t> b) {
    assert(b.size() >= 8);
    auto u = [&](int i) { return static_cast<std::uint64_t>(b[i]); };
    return ((u(0) << 56) | (u(1) << 48) | (u(2) << 40) | (u(3) << 32) | (u(4) << 24) | (u(5) << 16) | (u(6) << 8) | u(7));
}

inline void put_u16(std::span<std::uint8_t> b, std::uint16_t v) {
    assert(b.size() >= 2);
    b[0] = static_cast<std::uint8_t>(v >> 8);
    b[1] = static_cast<std::uint8_t>(v);
}

inline void put_u32(std::span<std::uint8_t> b, std::uint32_t v) {
    assert(b.size() >= 4);
    b[0] = static_cast<std::uint8_t>(v >> 24);
    b[1] = static_cast<std::uint8_t>(v >> 16);
    b[2] = static_cast<std::uint8_t>(v >> 8);
    b[3] = static_cast<std::uint8_t>(v);
}

inline void put_u64(std::span<std::uint8_t> b, std::uint64_t v) {
    assert(b.size() >= 8);
    b[0] = static_cast<std::uint8_t>(v >> 56);
    b[1] = static_cast<std::uint8_t>(v >> 48);
    b[2] = static_cast<std::uint8_t>(v >> 40);
    b[3] = static_cast<std::uint8_t>(v >> 32);
    b[4] = static_cast<std::uint8_t>(v >> 24);
    b[5] = static_cast<std::uint8_t>(v >> 16);
    b[6] = static_cast<std::uint8_t>(v >> 8);
    b[7] = static_cast<std::uint8_t>(v);
}
}
