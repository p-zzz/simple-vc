#include "session/session.hpp"

#include <limits>

#include <sodium.h>

namespace session {

namespace {

std::array<std::uint8_t, crypto_aead_chacha20poly1305_IETF_NPUBBYTES> nonce(std::uint64_t counter) {
    // The header carries the counter big-endian; the nonce wants it
    // little-endian. Write the number, never copy the header bytes.
    std::array<std::uint8_t, crypto_aead_chacha20poly1305_IETF_NPUBBYTES> n{};
    for (int i = 0; i < 8; i++) n[4 + i] = static_cast<std::uint8_t>(counter >> (8 * i));
    return n;
}

}   // namespace

Session::Session(const noise::Key& send, const noise::Key& recv) : send_key_(send), recv_key_(recv) {}

Session::~Session() {
    sodium_memzero(send_key_.data(), send_key_.size());
    sodium_memzero(recv_key_.data(), recv_key_.size());
}

std::size_t Session::seal(proto::Type type, std::uint16_t id, std::span<const std::uint8_t> payload,
                          std::span<std::uint8_t> out) {
    std::size_t total = proto::header_len + payload.size() + proto::tag_len;
    if (total > proto::max_datagram || out.size() < total) return 0;
    // Never wrap: 2^64 - 1 is not used, the session ends before (section 6.3).
    if (send_ctr_ == std::numeric_limits<std::uint64_t>::max()) return 0;

    std::uint64_t counter = send_ctr_++;
    proto::put_header(out, proto::Header{type, id, counter});
    auto n = nonce(counter);
    unsigned long long clen = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(out.data() + proto::header_len, &clen, payload.data(),
                                              payload.size(), out.data(), proto::header_len, nullptr,
                                              n.data(), send_key_.data());
    return proto::header_len + static_cast<std::size_t>(clen);
}

OpenError Session::open(std::span<const std::uint8_t> pkt, proto::Header& hdr, std::span<std::uint8_t> plain,
                        std::size_t& plain_len) {
    std::span<const std::uint8_t> rest;
    if (proto::parse_header(pkt, hdr, rest) != proto::Error::ok) return OpenError::malformed;
    if (plain.size() < rest.size() - proto::tag_len) return OpenError::malformed;
    if (!window_.check(hdr.counter)) return OpenError::replayed;

    auto n = nonce(hdr.counter);
    unsigned long long mlen = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(plain.data(), &mlen, nullptr, rest.data(), rest.size(),
                                                  pkt.data(), proto::header_len, n.data(),
                                                  recv_key_.data()) != 0) {
        return OpenError::bad_auth;
    }
    window_.accept(hdr.counter);
    plain_len = static_cast<std::size_t>(mlen);
    return OpenError::ok;
}

}   // namespace session
