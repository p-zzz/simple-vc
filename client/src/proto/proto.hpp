#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace proto {

inline constexpr std::size_t header_len      = 11;
inline constexpr std::size_t tag_len         = 16;
inline constexpr std::size_t min_session_len = header_len + tag_len;
inline constexpr std::size_t max_datagram    = 1200;

inline constexpr std::uint8_t first_session_type = 0x10;

inline constexpr std::size_t voice_header_len = 3;
inline constexpr std::uint8_t flag_end        = 0x01;

inline constexpr std::size_t ping_len         = 5;
inline constexpr std::size_t pong_len         = 4;

inline constexpr int max_roster_clients         = 32;
inline constexpr std::size_t max_name_len       = 32;   // bytes

enum class Error : std::uint8_t { ok, too_short, too_long, not_session, empty_frame, too_many, bad_name, wrong_type, bad_length };
const char* to_string(Error e);

// Packet types, protocol section 3. Below 0x10: handshake, plain.
// 0x10 and above: session, always encrypted.
enum class Type : std::uint8_t {
    hello     = 0x01,
    challenge = 0x02,
    // 0x03 is reserved: it was WELCOME in an earlier draft and is never reused.
    reject    = 0x04,
    connect   = 0x05,
    accept    = 0x06,
    finish    = 0x07,
    voice     = 0x10,
    ping      = 0x11,
    pong      = 0x12,
    bye       = 0x13,
    roster    = 0x14,
    welcome   = 0x15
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

struct Ping {
    std::uint32_t token;
    std::uint8_t  room;
};

struct Pong {
    std::uint32_t token;
};

struct RosterEntry {
    std::uint16_t id;
    std::uint8_t  room;
    std::string   name;
};

[[nodiscard]] Error parse_header(std::span<const std::uint8_t> pkt,
                                Header& out,
                                std::span<const std::uint8_t>& rest);
// put / write functions return number of bytes written
std::size_t put_header(std::span<std::uint8_t> dst, const Header& h);

[[nodiscard]] Error parse_voice(std::span<const std::uint8_t> payload, Voice& out);
// Writes frame_seq | flags | opus. Returns the bytes written, or 0 if dst is too small.
std::size_t write_voice(std::span<std::uint8_t> dst, const Voice& v);

// Wrap-aware frame_seq order (section 5): a is newer than b when it is less
// than half the range (32768) ahead of b. seq_newer(0, 65535) is true.
inline bool seq_newer(std::uint16_t a, std::uint16_t b) {
    std::uint16_t ahead = static_cast<std::uint16_t>(a - b);
    return ahead != 0 && ahead < 0x8000;
}
// Signed distance from b to a, in -32768..32767 (a - b, wrap-aware).
inline int seq_diff(std::uint16_t a, std::uint16_t b) {
    return static_cast<std::int16_t>(static_cast<std::uint16_t>(a - b));
}

[[nodiscard]] Error parse_ping(std::span<const std::uint8_t> payload, Ping& out);
[[nodiscard]] Error parse_pong(std::span<const std::uint8_t> payload, Pong& out);

std::size_t write_ping(std::span<std::uint8_t> dst, const Ping& p);

[[nodiscard]] Error parse_bye(std::span<const std::uint8_t> payload);

bool is_valid_utf8(std::span<const std::uint8_t> bytes);
[[nodiscard]] Error parse_roster(std::span<const std::uint8_t> payload, std::vector<RosterEntry>& r);
std::size_t append_roster(std::span<std::uint8_t> dst, const std::vector<RosterEntry>& r);

}   // namespace proto
