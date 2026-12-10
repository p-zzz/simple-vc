#include "crypto/noise.hpp"

#include <algorithm>
#include <string_view>

#include <sodium.h>

namespace noise {

namespace {

constexpr std::string_view protocol_name = "Noise_XX_25519_ChaChaPoly_BLAKE2b";

View view(const Key& k) { return {k.data(), k.size()}; }
View view(const Hash& h) { return {h.data(), h.size()}; }

// Noise's nonce: 32 bits of zeros, then the 64-bit counter little-endian.
std::array<std::uint8_t, crypto_aead_chacha20poly1305_IETF_NPUBBYTES> nonce(std::uint64_t n) {
    std::array<std::uint8_t, crypto_aead_chacha20poly1305_IETF_NPUBBYTES> out{};
    for (int i = 0; i < 8; i++) out[4 + i] = static_cast<std::uint8_t>(n >> (8 * i));
    return out;
}

// The first 32 bytes of a 64-byte HKDF output: with a 64-byte hash, Noise
// truncates the cipher keys (spec 5.2, MixKey and Split).
Key truncate(const Hash& h) {
    Key k;
    std::copy_n(h.begin(), key_len, k.begin());
    return k;
}

}   // namespace

// ---- primitives ------------------------------------------------------------

Keypair Keypair::generate() {
    Keypair kp;
    randombytes_buf(kp.priv.data(), kp.priv.size());
    crypto_scalarmult_base(kp.pub.data(), kp.priv.data());
    return kp;
}

Keypair Keypair::from_private(const Key& priv) {
    Keypair kp;
    kp.priv = priv;
    crypto_scalarmult_base(kp.pub.data(), kp.priv.data());
    return kp;
}

Hash hash(View a, View b) {
    Hash out;
    crypto_generichash_blake2b_state st;
    crypto_generichash_blake2b_init(&st, nullptr, 0, out.size());
    crypto_generichash_blake2b_update(&st, a.data(), a.size());
    crypto_generichash_blake2b_update(&st, b.data(), b.size());
    crypto_generichash_blake2b_final(&st, out.data(), out.size());
    return out;
}

Hash hmac(View key, View data) {
    // RFC 2104: a key longer than one block is hashed first; then it is
    // padded with zeros to one block.
    std::array<std::uint8_t, block_len> block{};
    if (key.size() > block_len) {
        Hash k = hash(key);
        std::copy(k.begin(), k.end(), block.begin());
    } else {
        std::copy(key.begin(), key.end(), block.begin());
    }

    std::array<std::uint8_t, block_len> ipad, opad;
    for (std::size_t i = 0; i < block_len; i++) {
        ipad[i] = block[i] ^ 0x36;
        opad[i] = block[i] ^ 0x5c;
    }
    Hash inner = hash(ipad, data);
    Hash outer = hash(opad, inner);
    sodium_memzero(block.data(), block.size());
    sodium_memzero(ipad.data(), ipad.size());
    sodium_memzero(opad.data(), opad.size());
    return outer;
}

void hkdf(const Hash& chaining_key, View ikm, Hash& out1, Hash& out2) {
    Hash temp_key = hmac(view(chaining_key), ikm);
    const std::uint8_t one = 0x01;
    out1 = hmac(view(temp_key), View(&one, 1));
    std::array<std::uint8_t, hash_len + 1> in2;
    std::copy(out1.begin(), out1.end(), in2.begin());
    in2[hash_len] = 0x02;
    out2 = hmac(view(temp_key), in2);
    sodium_memzero(temp_key.data(), temp_key.size());
}

Bytes encrypt(const Key& k, std::uint64_t n, View ad, View plaintext) {
    Bytes out(plaintext.size() + tag_len);
    auto iv = nonce(n);
    unsigned long long out_len = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(out.data(), &out_len, plaintext.data(), plaintext.size(),
                                              ad.data(), ad.size(), nullptr, iv.data(), k.data());
    out.resize(static_cast<std::size_t>(out_len));
    return out;
}

std::optional<Bytes> decrypt(const Key& k, std::uint64_t n, View ad, View ciphertext) {
    if (ciphertext.size() < tag_len) return std::nullopt;
    Bytes out(ciphertext.size() - tag_len);
    auto iv = nonce(n);
    unsigned long long out_len = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(out.data(), &out_len, nullptr, ciphertext.data(),
                                                  ciphertext.size(), ad.data(), ad.size(), iv.data(),
                                                  k.data()) != 0) {
        return std::nullopt;
    }
    out.resize(static_cast<std::size_t>(out_len));
    return out;
}

std::optional<Key> dh(const Key& priv, const Key& pub) {
    Key out;
    // libsodium returns -1 when the result is all zeros; Go's X25519 refuses
    // the same case, so both sides agree that such a handshake fails.
    if (crypto_scalarmult(out.data(), priv.data(), pub.data()) != 0) return std::nullopt;
    return out;
}

// ---- SymmetricState --------------------------------------------------------

SymmetricState::SymmetricState(std::string_view name) {
    // InitializeSymmetric: a name of at most 64 bytes is used as h directly,
    // padded with zeros. Ours is 33 bytes.
    if (name.size() <= hash_len) {
        std::copy(name.begin(), name.end(), h_.begin());
    } else {
        h_ = hash(View(reinterpret_cast<const std::uint8_t*>(name.data()), name.size()));
    }
    ck_ = h_;
}

SymmetricState::~SymmetricState() {
    sodium_memzero(ck_.data(), ck_.size());
    sodium_memzero(k_.data(), k_.size());
}

void SymmetricState::mix_key(View ikm) {
    Hash temp_k;
    // hkdf reads ck_ before it writes the new one, so passing it twice is safe.
    hkdf(ck_, ikm, ck_, temp_k);
    k_ = truncate(temp_k);
    has_key_ = true;
    n_ = 0;
    sodium_memzero(temp_k.data(), temp_k.size());
}

void SymmetricState::mix_hash(View data) {
    h_ = hash(view(h_), data);
}

Bytes SymmetricState::encrypt_and_hash(View plaintext) {
    // Before the first MixKey there is no key: the "ciphertext" is the plaintext.
    Bytes c = has_key_ ? encrypt(k_, n_++, view(h_), plaintext) : Bytes(plaintext.begin(), plaintext.end());
    mix_hash(c);
    return c;
}

std::optional<Bytes> SymmetricState::decrypt_and_hash(View ciphertext) {
    std::optional<Bytes> p;
    if (has_key_) {
        p = decrypt(k_, n_, view(h_), ciphertext);
        if (!p) return std::nullopt;
        n_++;
    } else {
        p = Bytes(ciphertext.begin(), ciphertext.end());
    }
    mix_hash(ciphertext);
    return p;
}

void SymmetricState::split(Key& k1, Key& k2) const {
    Hash t1, t2;
    hkdf(ck_, {}, t1, t2);
    k1 = truncate(t1);
    k2 = truncate(t2);
    sodium_memzero(t1.data(), t1.size());
    sodium_memzero(t2.data(), t2.size());
}

// ---- HandshakeXX -----------------------------------------------------------

HandshakeXX::HandshakeXX(Role role, const Keypair& static_key, View prologue,
                         std::optional<Keypair> fixed_ephemeral)
    : role_(role), ss_(protocol_name), s_(static_key),
      e_(fixed_ephemeral ? *fixed_ephemeral : Keypair::generate()) {
    ss_.mix_hash(prologue);
}

bool HandshakeXX::my_turn() const {
    // Messages 1 and 3 (steps 0 and 2) are the initiator's, message 2 the responder's.
    bool initiator_writes = step_ != 1;
    return !failed_ && step_ < 3 && (role_ == Role::initiator) == initiator_writes;
}

std::optional<Bytes> HandshakeXX::write_message(View payload) {
    if (!my_turn()) return std::nullopt;
    Bytes out;
    auto append = [&](View v) { out.insert(out.end(), v.begin(), v.end()); };
    auto mix_dh = [&](const Key& priv, const std::optional<Key>& pub) {
        auto shared = pub ? dh(priv, *pub) : std::nullopt;
        if (!shared) return false;
        ss_.mix_key(view(*shared));
        sodium_memzero(shared->data(), shared->size());
        return true;
    };

    switch (step_) {
        case 0:   // -> e
            append(view(e_.pub));
            ss_.mix_hash(view(e_.pub));
            break;
        case 1:   // <- e, ee, s, es   (we are the responder)
            append(view(e_.pub));
            ss_.mix_hash(view(e_.pub));
            if (!mix_dh(e_.priv, re_)) { failed_ = true; return std::nullopt; }   // ee
            append(ss_.encrypt_and_hash(view(s_.pub)));                          // s
            if (!mix_dh(s_.priv, re_)) { failed_ = true; return std::nullopt; }   // es: DH(s, re) on this side
            break;
        case 2:   // -> s, se   (we are the initiator)
            append(ss_.encrypt_and_hash(view(s_.pub)));                          // s
            if (!mix_dh(s_.priv, re_)) { failed_ = true; return std::nullopt; }   // se: DH(s, re) on this side
            break;
    }
    append(ss_.encrypt_and_hash(payload));
    step_++;
    return out;
}

std::optional<Bytes> HandshakeXX::read_message(View msg) {
    if (failed_ || step_ >= 3 || my_turn()) return std::nullopt;
    auto fail = [&]() -> std::optional<Bytes> { failed_ = true; return std::nullopt; };
    auto take_key = [&](std::size_t at) {
        Key k;
        std::copy_n(msg.begin() + static_cast<std::ptrdiff_t>(at), key_len, k.begin());
        return k;
    };
    auto mix_dh = [&](const Key& priv, const std::optional<Key>& pub) {
        auto shared = pub ? dh(priv, *pub) : std::nullopt;
        if (!shared) return false;
        ss_.mix_key(view(*shared));
        sodium_memzero(shared->data(), shared->size());
        return true;
    };

    std::size_t pos = 0;
    switch (step_) {
        case 0:   // -> e   (we are the responder)
            if (msg.size() < dh_len) return fail();
            re_ = take_key(0);
            ss_.mix_hash(view(*re_));
            pos = dh_len;
            break;
        case 1: {   // <- e, ee, s, es   (we are the initiator)
            if (msg.size() < dh_len + key_len + tag_len) return fail();
            re_ = take_key(0);
            ss_.mix_hash(view(*re_));
            if (!mix_dh(e_.priv, re_)) return fail();                            // ee
            auto s = ss_.decrypt_and_hash(msg.subspan(dh_len, key_len + tag_len));   // s
            if (!s) return fail();
            rs_ = Key{};
            std::copy(s->begin(), s->end(), rs_->begin());
            if (!mix_dh(e_.priv, rs_)) return fail();                            // es: DH(e, rs) on this side
            pos = dh_len + key_len + tag_len;
            break;
        }
        case 2: {   // -> s, se   (we are the responder)
            if (msg.size() < key_len + tag_len) return fail();
            auto s = ss_.decrypt_and_hash(msg.subspan(0, key_len + tag_len));    // s
            if (!s) return fail();
            rs_ = Key{};
            std::copy(s->begin(), s->end(), rs_->begin());
            if (!mix_dh(e_.priv, rs_)) return fail();                            // se: DH(e, rs) on this side
            pos = key_len + tag_len;
            break;
        }
    }
    auto payload = ss_.decrypt_and_hash(msg.subspan(pos));
    if (!payload) return fail();
    step_++;
    return payload;
}

}   // namespace noise
