#pragma once
// One encrypted session with the server (protocol section 6): the two keys
// from the handshake, our send counter and the replay window for what the
// server sends us.
//
//   packet = type (1) | id (2) | counter (8, big-endian) | ciphertext | tag (16)
//   nonce  = 00 00 00 00 | counter (8, little-endian)
//   associated data = the 11 header bytes
//
// Not thread-safe: one thread (the network thread) owns it.

#include <cstddef>
#include <cstdint>
#include <span>

#include "crypto/noise.hpp"
#include "proto/proto.hpp"
#include "session/replay.hpp"

namespace session {

enum class OpenError { ok, malformed, replayed, bad_auth };

class Session {
public:
    // send: client to server (Noise's first Split key). recv: server to client.
    Session(const noise::Key& send, const noise::Key& recv);
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    // Seals one packet into out with the next counter. Returns its length,
    // or 0 if the payload is too big, out too small, or the counter is used up
    // (then the session must end and a new handshake start).
    std::size_t seal(proto::Type type, std::uint16_t id, std::span<const std::uint8_t> payload,
                     std::span<std::uint8_t> out);

    // Opens one packet. Checks in the order of section 6.6: length and type,
    // replay window, authentication, and only then updates the window.
    // On success hdr is filled and plain holds the payload (plain_len bytes);
    // plain must have room for proto::max_datagram bytes.
    OpenError open(std::span<const std::uint8_t> pkt, proto::Header& hdr,
                   std::span<std::uint8_t> plain, std::size_t& plain_len);

    std::uint64_t next_send_counter() const { return send_ctr_; }

private:
    noise::Key send_key_;
    noise::Key recv_key_;
    std::uint64_t send_ctr_ = 0;   // the first packet we send uses 0
    ReplayWindow window_;
};

}   // namespace session
