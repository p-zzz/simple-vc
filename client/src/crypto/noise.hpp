#pragma once
// Noise_XX_25519_ChaChaPoly_BLAKE2b, written out by hand on libsodium.
//
// Why by hand: the protocol needs the handshake hash after messages 2 and 3
// (for the password proofs) and the raw keys from Split (for the session
// packets), which Noise libraries tend to hide. The spec is short:
// https://noiseprotocol.org/noise.html (revision 34), sections 4 and 5.
// Names below follow the spec, so the two can be read side by side.
//
// The server uses github.com/flynn/noise; tests/crypto_vectors.txt holds its
// output for fixed keys, and the C++ must match it byte for byte.
//
// Call sodium_init() once before using anything here.

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace noise {

inline constexpr std::size_t dh_len    = 32;   // X25519 key size
inline constexpr std::size_t hash_len  = 64;   // BLAKE2b-512
inline constexpr std::size_t block_len = 128;  // BLAKE2b block size, for HMAC
inline constexpr std::size_t key_len   = 32;   // ChaCha20-Poly1305 key
inline constexpr std::size_t tag_len   = 16;

using Bytes = std::vector<std::uint8_t>;
using Key   = std::array<std::uint8_t, key_len>;
using Hash  = std::array<std::uint8_t, hash_len>;
using View  = std::span<const std::uint8_t>;

struct Keypair {
    Key priv{};
    Key pub{};

    static Keypair generate();
    // Recomputes the public key from a stored private key.
    static Keypair from_private(const Key& priv);
};

// ---- the primitive functions (spec section 4) -----------------------------

// HASH(a || b), BLAKE2b with a 64-byte output.
Hash hash(View a, View b = {});
// HMAC-HASH(key, data) with block size 128 (RFC 2104). libsodium has no
// HMAC-BLAKE2b, so it is built here on the plain hash.
Hash hmac(View key, View data);
// HKDF(chaining_key, input_key_material, 2), spec section 4.3.
void hkdf(const Hash& chaining_key, View ikm, Hash& out1, Hash& out2);
// ChaCha20-Poly1305 with the Noise nonce: 4 zero bytes, then n as 8 bytes
// little-endian. (The session packets use the same nonce layout.)
Bytes encrypt(const Key& k, std::uint64_t n, View ad, View plaintext);
// Empty optional when authentication fails.
std::optional<Bytes> decrypt(const Key& k, std::uint64_t n, View ad, View ciphertext);
// X25519. Empty optional if the result is all zeros (a low-order peer key).
std::optional<Key> dh(const Key& priv, const Key& pub);

// ---- SymmetricState (spec section 5.2) ------------------------------------

class SymmetricState {
public:
    explicit SymmetricState(std::string_view protocol_name);
    ~SymmetricState();

    void mix_key(View ikm);
    void mix_hash(View data);
    Bytes encrypt_and_hash(View plaintext);
    std::optional<Bytes> decrypt_and_hash(View ciphertext);
    // Split: the two transport keys. First: initiator to responder.
    void split(Key& k1, Key& k2) const;

    const Hash& h() const { return h_; }

private:
    Hash ck_{};
    Hash h_{};
    Key k_{};
    bool has_key_ = false;
    std::uint64_t n_ = 0;
};

// ---- the XX handshake ------------------------------------------------------
//
//   XX:
//     -> e
//     <- e, ee, s, es
//     -> s, se
//
// The client is the initiator. The responder side exists for the unit tests
// (a whole handshake in one process); the client never runs it on the wire.

class HandshakeXX {
public:
    enum class Role { initiator, responder };

    // fixed_ephemeral is for test vectors only; normally a fresh key is made.
    HandshakeXX(Role role, const Keypair& static_key, View prologue,
                std::optional<Keypair> fixed_ephemeral = std::nullopt);

    // Writes the next message, which must be ours to write. Empty optional if
    // it is not our turn or a DH result was invalid.
    std::optional<Bytes> write_message(View payload);
    // Reads the next message and returns its payload. Empty optional if it is
    // not our turn, the message has the wrong length or does not decrypt.
    // After a failure the handshake is dead: start a new one.
    std::optional<Bytes> read_message(View message);

    // The handshake hash h right now. After message 2 it is the h2 of the
    // protocol, after message 3 the h3.
    const Hash& handshake_hash() const { return ss_.h(); }
    // The peer's long-term key, known after message 2 (initiator) or 3 (responder).
    const std::optional<Key>& remote_static() const { return rs_; }
    bool finished() const { return step_ == 3 && !failed_; }
    // The two session keys. Only valid when finished().
    // c2s is initiator to responder (Noise's first cipher state).
    void split(Key& c2s, Key& s2c) const { ss_.split(c2s, s2c); }

private:
    bool my_turn() const;

    Role role_;
    SymmetricState ss_;
    Keypair s_;
    Keypair e_;
    std::optional<Key> re_;
    std::optional<Key> rs_;
    int step_ = 0;       // messages done: 0, 1, 2 or 3
    bool failed_ = false;
};

}   // namespace noise
