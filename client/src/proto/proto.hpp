#pragma once
#include <cstddef>
#include <cstdint>
#include <span>

namespace proto {

inline constexpr std::size_t header_len      = 11;
inline constexpr std::size_t tag_len         = 16;
inline constexpr std::size_t min_session_len = header_len + tag_len;
inline constexpr std::size_t max_datagram    = 1200;

inline constexpr std::uint8_t first_session_type = 0x10;

inline constexpr std::size_t voice_header_len = 3;
inline constexpr std::uint8_t flag_end        = 0x01;

enum class Error : std::uint8_t { ok, too_short, too_long, not_session, empty_frame, too_many, bad_name };
const char* to_string(Error e);

enum class Type : std::uint8_t {
    hello     = 0x01,
    challenge = 0x02,
    welcome   = 0x03,
    reject    = 0x04,
    voice     = 0x10,
    ping      = 0x11,
    pong      = 0x12,
    bye       = 0x13,
    roster    = 0x14
};

struct Header {
    Type          type;
    std::uint16_t id;
    std::uint64_t counter;
};

struct Voice {
    std::uint16_t                 seq;
    std::uint8_t                  flags;
    std::span<const std::uint8_t> opus;
};

[[nodiscard]] Error parse_header(std::span<const std::uint8_t> pkt,
                                Header& out,
                                std::span<const std::uint8_t>& rest);
void put_header(std::span<std::uint8_t> dst, const Header& h);

[[nodiscard]] Error parse_voice(std::span<const std::uint8_t> payload, Voice& out);

}   // namespace proto
