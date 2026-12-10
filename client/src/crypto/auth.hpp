#pragma once
// The password parts of the handshake (protocol section 7.2 and 7.6).
//
//   K_pw         = Argon2id(password, salt, t = 2, m = 64 MiB, p = 1), 32 bytes
//   client proof = BLAKE2b-256(key = K_pw, "client" || h2)
//   server proof = BLAKE2b-256(key = K_pw, "server" || h3)
//
// Only used when enrolling. Logging in needs no password.

#include <optional>
#include <string_view>

#include "crypto/noise.hpp"
#include "proto/handshake.hpp"

namespace auth {

// Slow on purpose (about half a second and 64 MiB of memory): never call it
// on the UI thread or in an audio callback. Empty optional if the memory
// cannot be allocated.
std::optional<noise::Key> derive_password_key(std::string_view password, const proto::Salt& salt);

proto::Proof client_proof(const noise::Key& kpw, const noise::Hash& h2);
proto::Proof server_proof(const noise::Key& kpw, const noise::Hash& h3);

// Constant-time comparison, so timing does not tell how much of a proof matched.
bool proofs_equal(const proto::Proof& a, const proto::Proof& b);

}   // namespace auth
