// Noise, HMAC, HKDF, Argon2id and the proofs, checked against values made by
// the server's own Go libraries (tests/crypto_vectors.txt).

#include <doctest.h>

#include <algorithm>
#include <string>

#include "crypto/auth.hpp"
#include "crypto/noise.hpp"
#include "test_util.hpp"

using testutil::key;
using testutil::vec;

namespace {

std::vector<std::uint8_t> bytes(const noise::Hash& h) { return {h.begin(), h.end()}; }
std::vector<std::uint8_t> bytes(const noise::Key& k) { return {k.begin(), k.end()}; }
noise::View text(const char* s) { return {reinterpret_cast<const std::uint8_t*>(s), std::char_traits<char>::length(s)}; }

}   // namespace

TEST_CASE("hmac-blake2b matches Go crypto/hmac") {
    CHECK(bytes(noise::hmac(vec("hmac_key_short"), vec("hmac_data"))) == vec("hmac_short"));
    // A key longer than the 128-byte block is hashed first.
    CHECK(bytes(noise::hmac(vec("hmac_key_long"), vec("hmac_data"))) == vec("hmac_long"));
}

TEST_CASE("hkdf: the second output depends on the first") {
    noise::Hash ck{};
    noise::Hash a1, a2, b1, b2;
    noise::hkdf(ck, text("ikm"), a1, a2);
    noise::hkdf(ck, text("ikm"), b1, b2);
    CHECK(a1 == b1);
    CHECK(a2 == b2);
    CHECK(a1 != a2);
    // By definition: out1 = HMAC(temp, 0x01), out2 = HMAC(temp, out1 || 0x02).
    noise::Hash temp = noise::hmac(ck, text("ikm"));
    const std::uint8_t one = 1;
    CHECK(noise::hmac(temp, noise::View(&one, 1)) == a1);
    std::vector<std::uint8_t> in2(a1.begin(), a1.end());
    in2.push_back(2);
    CHECK(noise::hmac(temp, in2) == a2);
}

TEST_CASE("argon2id with the protocol parameters matches Go") {
    proto::Salt salt;
    std::copy_n(vec("argon_salt").begin(), salt.size(), salt.begin());
    auto pw = vec("argon_password");
    auto kpw = auth::derive_password_key(std::string(pw.begin(), pw.end()), salt);
    REQUIRE(kpw);
    CHECK(bytes(*kpw) == vec("argon_kpw"));
    // An empty password is allowed (section 7.2).
    auto empty = auth::derive_password_key("", salt);
    REQUIRE(empty);
    CHECK(bytes(*empty) == vec("argon_kpw_empty"));
}

TEST_CASE("public keys from private keys") {
    auto kp = noise::Keypair::from_private(key(vec("client_static_priv")));
    CHECK(bytes(kp.pub) == vec("client_static_pub"));
    auto sp = noise::Keypair::from_private(key(vec("server_static_priv")));
    CHECK(bytes(sp.pub) == vec("server_static_pub"));
}

TEST_CASE("Noise XX: byte-identical to flynn/noise, both roles") {
    auto cs = noise::Keypair::from_private(key(vec("client_static_priv")));
    auto ce = noise::Keypair::from_private(key(vec("client_eph_priv")));
    auto ss = noise::Keypair::from_private(key(vec("server_static_priv")));
    auto se = noise::Keypair::from_private(key(vec("server_eph_priv")));
    noise::View prologue = text("svc-voice-1");

    noise::HandshakeXX client(noise::HandshakeXX::Role::initiator, cs, prologue, ce);
    noise::HandshakeXX server(noise::HandshakeXX::Role::responder, ss, prologue, se);

    auto m1 = client.write_message({});
    REQUIRE(m1);
    CHECK(*m1 == vec("msg1"));
    REQUIRE(server.read_message(*m1));

    auto m2 = server.write_message({});
    REQUIRE(m2);
    CHECK(*m2 == vec("msg2"));
    CHECK(m2->size() == 96);
    auto p2 = client.read_message(*m2);
    REQUIRE(p2);
    CHECK(p2->empty());
    CHECK(bytes(client.handshake_hash()) == vec("h2"));
    CHECK(bytes(server.handshake_hash()) == vec("h2"));
    REQUIRE(client.remote_static());
    CHECK(bytes(*client.remote_static()) == vec("server_static_pub"));

    // Message 3 carries the enrollment payload with the client proof over h2.
    proto::Salt salt;
    std::copy_n(vec("argon_salt").begin(), salt.size(), salt.begin());
    auto kpw = key(vec("argon_kpw"));
    auto proof = auth::client_proof(kpw, client.handshake_hash());
    CHECK(bytes(proof) == vec("client_proof"));
    auto payload = proto::build_finish_payload(proto::Mode::enroll, "alice", proof);
    CHECK(payload == vec("msg3_payload"));

    auto m3 = client.write_message(payload);
    REQUIRE(m3);
    CHECK(*m3 == vec("msg3"));
    auto p3 = server.read_message(*m3);
    REQUIRE(p3);
    CHECK(*p3 == payload);
    REQUIRE(server.remote_static());
    CHECK(bytes(*server.remote_static()) == vec("client_static_pub"));

    CHECK(client.finished());
    CHECK(server.finished());
    CHECK(bytes(client.handshake_hash()) == vec("h3"));
    CHECK(bytes(auth::server_proof(kpw, client.handshake_hash())) == vec("server_proof"));

    noise::Key c1, c2, s1, s2;
    client.split(c1, c2);
    server.split(s1, s2);
    CHECK(bytes(c1) == vec("key_c2s"));
    CHECK(bytes(c2) == vec("key_s2c"));
    CHECK(c1 == s1);
    CHECK(c2 == s2);
}

TEST_CASE("Noise XX: a full handshake with fresh keys in one process") {
    auto cs = noise::Keypair::generate();
    auto ss = noise::Keypair::generate();
    noise::HandshakeXX client(noise::HandshakeXX::Role::initiator, cs, text("svc-voice-1"));
    noise::HandshakeXX server(noise::HandshakeXX::Role::responder, ss, text("svc-voice-1"));
    auto m1 = client.write_message({});
    REQUIRE(server.read_message(*m1));
    auto m2 = server.write_message({});
    REQUIRE(client.read_message(*m2));
    std::vector<std::uint8_t> hello = {1, 0};
    auto m3 = client.write_message(hello);
    auto p3 = server.read_message(*m3);
    REQUIRE(p3);
    CHECK(*p3 == hello);
    CHECK(client.handshake_hash() == server.handshake_hash());
    CHECK(*client.remote_static() == ss.pub);
    CHECK(*server.remote_static() == cs.pub);
    noise::Key c1, c2, s1, s2;
    client.split(c1, c2);
    server.split(s1, s2);
    CHECK(c1 == s1);
    CHECK(c2 == s2);
    CHECK(c1 != c2);
}

TEST_CASE("Noise XX: failures") {
    auto cs = noise::Keypair::generate();
    auto ss = noise::Keypair::generate();

    SUBCASE("different prologue: message 2 does not decrypt") {
        noise::HandshakeXX client(noise::HandshakeXX::Role::initiator, cs, text("svc-voice-1"));
        noise::HandshakeXX server(noise::HandshakeXX::Role::responder, ss, text("svc-voice-2"));
        REQUIRE(server.read_message(*client.write_message({})));
        CHECK_FALSE(client.read_message(*server.write_message({})));
        CHECK_FALSE(client.finished());
        // A dead handshake stays dead.
        CHECK_FALSE(client.write_message({}));
    }
    SUBCASE("a flipped bit in message 2") {
        noise::HandshakeXX client(noise::HandshakeXX::Role::initiator, cs, text("svc-voice-1"));
        noise::HandshakeXX server(noise::HandshakeXX::Role::responder, ss, text("svc-voice-1"));
        REQUIRE(server.read_message(*client.write_message({})));
        auto m2 = *server.write_message({});
        m2[40] ^= 1;
        CHECK_FALSE(client.read_message(m2));
    }
    SUBCASE("short message 2") {
        noise::HandshakeXX client(noise::HandshakeXX::Role::initiator, cs, text("svc-voice-1"));
        REQUIRE(client.write_message({}));
        CHECK_FALSE(client.read_message(std::vector<std::uint8_t>(95)));
    }
    SUBCASE("out of turn") {
        noise::HandshakeXX client(noise::HandshakeXX::Role::initiator, cs, text("svc-voice-1"));
        CHECK_FALSE(client.read_message(std::vector<std::uint8_t>(32)));
    }
    SUBCASE("an all-zero (low order) ephemeral key from the peer") {
        noise::HandshakeXX client(noise::HandshakeXX::Role::initiator, cs, text("svc-voice-1"));
        REQUIRE(client.write_message({}));
        CHECK_FALSE(client.read_message(std::vector<std::uint8_t>(96, 0)));
    }
}

TEST_CASE("proofs: compare, labels differ") {
    noise::Key kpw{};
    noise::Hash h{};
    auto c = auth::client_proof(kpw, h);
    auto s = auth::server_proof(kpw, h);
    CHECK_FALSE(auth::proofs_equal(c, s));
    CHECK(auth::proofs_equal(c, auth::client_proof(kpw, h)));
}
