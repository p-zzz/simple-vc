#include "crypto/auth.hpp"

#include <sodium.h>

namespace auth {

namespace {

// Constants of protocol version 1. Changing them breaks every login.
constexpr unsigned long long argon_time   = 2;
constexpr std::size_t        argon_memory = 64u * 1024u * 1024u;   // bytes
// Parallelism is 1: libsodium's Argon2id always uses one lane.

proto::Proof proof(const noise::Key& kpw, std::string_view label, const noise::Hash& h) {
    proto::Proof out;
    crypto_generichash_blake2b_state st;
    crypto_generichash_blake2b_init(&st, kpw.data(), kpw.size(), out.size());
    crypto_generichash_blake2b_update(&st, reinterpret_cast<const unsigned char*>(label.data()), label.size());
    crypto_generichash_blake2b_update(&st, h.data(), h.size());
    crypto_generichash_blake2b_final(&st, out.data(), out.size());
    return out;
}

}   // namespace

std::optional<noise::Key> derive_password_key(std::string_view password, const proto::Salt& salt) {
    static_assert(proto::salt_len == crypto_pwhash_SALTBYTES);
    noise::Key out;
    if (crypto_pwhash(out.data(), out.size(), password.data(), password.size(), salt.data(), argon_time,
                      argon_memory, crypto_pwhash_ALG_ARGON2ID13) != 0) {
        return std::nullopt;
    }
    return out;
}

proto::Proof client_proof(const noise::Key& kpw, const noise::Hash& h2) {
    return proof(kpw, "client", h2);
}

proto::Proof server_proof(const noise::Key& kpw, const noise::Hash& h3) {
    return proof(kpw, "server", h3);
}

bool proofs_equal(const proto::Proof& a, const proto::Proof& b) {
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

}   // namespace auth
