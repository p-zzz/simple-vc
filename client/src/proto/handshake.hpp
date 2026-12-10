#pragma once
// Handshake packets (types below 0x10) and the WELCOME payload.
// Layouts: protocol section 7.5. Every parser checks the length before it
// reads a byte, and returns an error instead of asserting: this is network data.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "proto/proto.hpp"

namespace proto {

inline constexpr std::uint8_t protocol_version = 1;
inline constexpr std::size_t  min_hello_len    = 128;
inline constexpr std::size_t  salt_len         = 16;
inline constexpr std::size_t  msg1_len         = 32;   // Noise message 1: the client's ephemeral key
inline constexpr std::size_t  msg2_len         = 96;   // Noise message 2: e (32) + encrypted s (48) + empty payload tag (16)
inline constexpr std::size_t  proof_len        = 32;
inline constexpr std::size_t  min_msg3_len     = 48 + 2 + 16;              // s + smallest payload + tag
inline constexpr std::size_t  max_msg3_len     = 48 + 2 + 32 + 32 + 16;   // s + payload with longest name and proof + tag
inline constexpr std::size_t  welcome_len      = 8;
inline constexpr std::size_t  welcome_proof_len = welcome_len + proof_len;

using Salt  = std::array<std::uint8_t, salt_len>;
using Proof = std::array<std::uint8_t, proof_len>;

enum class Mode : std::uint8_t { connect = 0, enroll = 1 };

// REJECT reasons, section 7.5.
enum class Reason : std::uint8_t {
    bad_version       = 0x01,
    server_full       = 0x02,
    not_enrolled      = 0x03,
    banned            = 0x04,
    enrollment_closed = 0x05,
    bad_password      = 0x06,
    bad_name          = 0x07,
    too_many_attempts = 0x08,
    try_again         = 0x09,
};
// Short name ("bad_password"), or "unknown" for a value not in the table.
const char* reason_name(std::uint8_t reason);
// A sentence for people ("The password is wrong.").
const char* reason_text(std::uint8_t reason);

struct Challenge {
    std::span<const std::uint8_t> cookie;   // points into the packet
    Salt salt;
};

struct Welcome {
    std::uint16_t id;
    std::uint32_t max_bitrate;
    std::uint8_t  max_clients;
    std::uint8_t  rooms;
    bool          has_proof;
    Proof         proof;   // only meaningful when has_proof
};

// HELLO: type | version | zero padding, 128 bytes in all.
std::vector<std::uint8_t> build_hello();

// CHALLENGE: type | cookie_len | cookie | salt(16).
[[nodiscard]] Error parse_challenge(std::span<const std::uint8_t> pkt, Challenge& out);

// CONNECT: type | cookie_len | cookie | msg1(32). Fails (empty result) if the
// cookie is longer than 255 bytes or msg1 is not 32 bytes.
std::vector<std::uint8_t> build_connect(std::span<const std::uint8_t> cookie,
                                        std::span<const std::uint8_t> msg1);

// ACCEPT: type | msg2(96). On success msg2 points into pkt.
[[nodiscard]] Error parse_accept(std::span<const std::uint8_t> pkt,
                                 std::span<const std::uint8_t>& msg2);

// FINISH: type | msg3. Empty result if msg3 has an impossible length.
std::vector<std::uint8_t> build_finish(std::span<const std::uint8_t> msg3);

// Payload of Noise message 3: mode | name_len | name | proof (enroll only).
// For Mode::connect the name must be empty and the proof is not written.
std::vector<std::uint8_t> build_finish_payload(Mode mode, std::string_view name, const Proof& proof);

// REJECT: type | reason. Any reason byte is accepted, so a newer server's
// reason still stops the handshake (reason_name says "unknown").
[[nodiscard]] Error parse_reject(std::span<const std::uint8_t> pkt, std::uint8_t& reason);

// WELCOME payload (inside the session packet): 8 bytes, or 40 with the proof.
[[nodiscard]] Error parse_welcome(std::span<const std::uint8_t> payload, Welcome& out);

}   // namespace proto
