// The handshake state machine against an in-process fake server built from
// the same Noise code (responder role), with a fake clock. The real server is
// checked by scripts/e2e.sh.

#include <doctest.h>

#include <array>
#include <string_view>

#include "crypto/auth.hpp"
#include "handshake/handshake.hpp"
#include "net/udp_socket.hpp"
#include "proto/bytes.hpp"

using namespace std::chrono_literals;
using handshake::Clock;
using handshake::State;
using B = std::vector<std::uint8_t>;

namespace {

noise::View prologue() {
    static constexpr std::string_view p = "svc-voice-1";
    return {reinterpret_cast<const std::uint8_t*>(p.data()), p.size()};
}

// Just enough of a server to answer one handshake.
struct FakeServer {
    noise::Keypair key = noise::Keypair::generate();
    proto::Salt salt{};
    noise::Key kpw{};
    noise::HandshakeXX hs{noise::HandshakeXX::Role::responder, key, prologue()};
    noise::Hash h2{};
    B last_finish_payload;
    std::unique_ptr<session::Session> session;

    B challenge() const {
        B p = {0x02, 4, 9, 9, 9, 9};
        p.insert(p.end(), salt.begin(), salt.end());
        return p;
    }
    B accept(const B& connect) {
        B msg1(connect.end() - 32, connect.end());
        REQUIRE(hs.read_message(msg1));
        auto m2 = *hs.write_message({});
        h2 = hs.handshake_hash();
        B p = {0x06};
        p.insert(p.end(), m2.begin(), m2.end());
        return p;
    }
    // Reads FINISH and answers with WELCOME (good_proof false: a wrong server proof).
    B welcome(const B& finish, bool good_proof = true) {
        auto payload = hs.read_message(std::span(finish).subspan(1));
        REQUIRE(payload);
        last_finish_payload = *payload;
        noise::Key c2s, s2c;
        hs.split(c2s, s2c);
        session = std::make_unique<session::Session>(s2c, c2s);
        B w = {0x00, 0x05, 0x00, 0x00, 0xFA, 0x00, 32, 4};
        if ((*payload)[0] == 1) {
            auto proof = auth::server_proof(kpw, hs.handshake_hash());
            if (!good_proof) proof[0] ^= 1;
            w.insert(w.end(), proof.begin(), proof.end());
        }
        std::array<std::uint8_t, proto::max_datagram> out;
        std::size_t n = session->seal(proto::Type::welcome, 0, w, out);
        return B(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(n));
    }
};

B only_packet(handshake::Handshake& h) {
    auto out = h.take_outgoing();
    REQUIRE(out.size() == 1);
    return out[0];
}

}   // namespace

TEST_CASE("handshake: login (mode 0) against the fake server") {
    FakeServer srv;
    auto me = noise::Keypair::generate();
    handshake::Handshake h({me, srv.key.pub, proto::Mode::connect, ""});
    auto t = Clock::time_point{} + 100s;

    h.start(t);
    CHECK(only_packet(h) == proto::build_hello());
    CHECK(h.state() == State::wait_challenge);

    h.on_datagram(srv.challenge(), t);
    auto connect = only_packet(h);
    CHECK(connect[0] == 0x05);
    CHECK(connect.size() == 2 + 4 + 32);

    h.on_datagram(srv.accept(connect), t);
    auto finish = only_packet(h);
    CHECK(finish[0] == 0x07);
    CHECK(h.state() == State::wait_welcome);

    h.on_datagram(srv.welcome(finish), t);
    CHECK(srv.last_finish_payload == B{0, 0});
    REQUIRE(h.state() == State::done);
    auto r = h.take_result();
    CHECK(r.welcome.id == 5);
    CHECK(r.welcome.max_bitrate == 64000);
    CHECK(r.welcome.rooms == 4);
    CHECK(r.server_key == srv.key.pub);
    REQUIRE(r.session);
    // WELCOME used the server's counter 0; our first packet uses our 0.
    CHECK(r.session->next_send_counter() == 0);
}

TEST_CASE("handshake: enroll (mode 1) asks for K_pw and checks the server proof") {
    FakeServer srv;
    srv.salt.fill(0x21);
    srv.kpw.fill(0x42);
    auto me = noise::Keypair::generate();
    handshake::Handshake h({me, std::nullopt, proto::Mode::enroll, "alice"});
    auto t = Clock::time_point{} + 100s;
    h.start(t);
    h.take_outgoing();
    h.on_datagram(srv.challenge(), t);
    CHECK(h.state() == State::need_password_key);
    CHECK(h.take_outgoing().empty());
    CHECK(h.salt() == srv.salt);
    CHECK_FALSE(h.deadline());   // no resends while K_pw is computed

    h.provide_password_key(srv.kpw, t);
    auto connect = only_packet(h);
    h.on_datagram(srv.accept(connect), t);
    auto finish = only_packet(h);

    SUBCASE("good proof") {
        h.on_datagram(srv.welcome(finish), t);
        CHECK(h.state() == State::done);
        // The payload carried the name and a client proof over h2.
        auto& p = srv.last_finish_payload;
        REQUIRE(p.size() == 2 + 5 + 32);
        CHECK(p[0] == 1);
        CHECK(std::string(p.begin() + 2, p.begin() + 7) == "alice");
        auto want = auth::client_proof(srv.kpw, srv.h2);
        CHECK(B(p.begin() + 7, p.end()) == B(want.begin(), want.end()));
    }
    SUBCASE("wrong server proof: an impostor") {
        h.on_datagram(srv.welcome(finish, false), t);
        CHECK(h.state() == State::failed);
        CHECK(h.failure() == handshake::Failure::bad_server_proof);
    }
}

TEST_CASE("handshake: a changed server key stops before FINISH") {
    FakeServer srv;
    auto me = noise::Keypair::generate();
    auto old_key = noise::Keypair::generate().pub;
    handshake::Handshake h({me, old_key, proto::Mode::connect, ""});
    auto t = Clock::time_point{} + 100s;
    h.start(t);
    h.take_outgoing();
    h.on_datagram(srv.challenge(), t);
    auto connect = only_packet(h);
    h.on_datagram(srv.accept(connect), t);
    CHECK(h.state() == State::failed);
    CHECK(h.failure() == handshake::Failure::identity_changed);
    CHECK(h.take_outgoing().empty());   // nothing sent: our key stays secret
    REQUIRE(h.server_key());
    CHECK(*h.server_key() == srv.key.pub);
}

TEST_CASE("handshake: resend after 1 s, 5 times, then give up") {
    auto me = noise::Keypair::generate();
    handshake::Handshake h({me, std::nullopt, proto::Mode::connect, ""});
    auto t = Clock::time_point{} + 100s;
    h.start(t);
    auto hello = only_packet(h);

    h.on_timer(t + 999ms);
    CHECK(h.take_outgoing().empty());
    for (int i = 1; i <= 5; i++) {
        t += 1s;
        REQUIRE(h.deadline());
        CHECK(*h.deadline() == t);
        h.on_timer(t);
        CHECK(only_packet(h) == hello);
        CHECK(h.state() == State::wait_challenge);
    }
    t += 1s;
    h.on_timer(t);
    CHECK(h.take_outgoing().empty());
    CHECK(h.state() == State::failed);
    CHECK(h.failure() == handshake::Failure::timeout);
}

TEST_CASE("handshake: CONNECT is resent byte-identical; a new CHALLENGE gives a new cookie") {
    FakeServer srv;
    auto me = noise::Keypair::generate();
    handshake::Handshake h({me, std::nullopt, proto::Mode::connect, ""});
    auto t = Clock::time_point{} + 100s;
    h.start(t);
    h.take_outgoing();
    h.on_datagram(srv.challenge(), t);
    auto connect = only_packet(h);
    h.on_timer(t + 1s);
    CHECK(only_packet(h) == connect);

    auto ch = srv.challenge();
    ch[2] = 0x77;   // a different cookie
    h.on_datagram(ch, t + 1500ms);
    auto connect2 = only_packet(h);
    CHECK(connect2[2] == 0x77);
    // Same Noise message 1 in both.
    CHECK(B(connect2.end() - 32, connect2.end()) == B(connect.end() - 32, connect.end()));
}

TEST_CASE("handshake: REJECT, junk and bad names") {
    auto me = noise::Keypair::generate();
    auto t = Clock::time_point{} + 100s;

    SUBCASE("REJECT stops it") {
        handshake::Handshake h({me, std::nullopt, proto::Mode::connect, ""});
        h.start(t);
        h.on_datagram(B{0x04, 0x03}, t);
        CHECK(h.state() == State::failed);
        CHECK(h.failure() == handshake::Failure::rejected);
        CHECK(h.reject_reason() == 3);
    }
    SUBCASE("junk is ignored") {
        handshake::Handshake h({me, std::nullopt, proto::Mode::connect, ""});
        h.start(t);
        h.take_outgoing();
        for (const B& junk : {B{}, B{0x02}, B{0x06, 1, 2}, B{0x04}, B{0x15, 0, 0}, B(1200, 0x10), B{0xFF}}) {
            h.on_datagram(junk, t);
            CHECK(h.state() == State::wait_challenge);
            CHECK(h.take_outgoing().empty());
        }
    }
    SUBCASE("a bad name is refused before anything is sent") {
        handshake::Handshake h({me, std::nullopt, proto::Mode::enroll, std::string(33, 'n')});
        h.start(t);
        CHECK(h.state() == State::failed);
        CHECK(h.failure() == handshake::Failure::bad_name);
        CHECK(h.take_outgoing().empty());
    }
    SUBCASE("a forged WELCOME is ignored, the real one still works") {
        FakeServer srv;
        handshake::Handshake h({me, std::nullopt, proto::Mode::connect, ""});
        h.start(t);
        h.take_outgoing();
        h.on_datagram(srv.challenge(), t);
        h.on_datagram(srv.accept(only_packet(h)), t);
        auto real = srv.welcome(only_packet(h));
        REQUIRE_FALSE(real.empty());
        auto forged = real;
        if (!forged.empty()) forged.back() ^= 1;   // spelled out for GCC's bounds check
        h.on_datagram(forged, t);
        CHECK(h.state() == State::wait_welcome);
        h.on_datagram(real, t);
        CHECK(h.state() == State::done);
    }
}

TEST_CASE("handshake: HELLO resends rotate through the server addresses") {
    FakeServer srv;
    auto me = noise::Keypair::generate();
    handshake::Options o{me, std::nullopt, proto::Mode::connect, ""};
    o.address_count = 3;   // say: two IPv4 addresses and one IPv6
    handshake::Handshake h(o);
    auto t = Clock::time_point{} + 100s;

    h.start(t);
    CHECK(h.address() == 0);   // the first HELLO goes to the first (IPv4) address
    auto hello = only_packet(h);

    // No reply: every resend goes to the next address, and wraps around.
    std::vector<std::size_t> seen;
    for (int i = 0; i < 4; i++) {
        t += 1s;
        h.on_timer(t);
        CHECK(only_packet(h) == hello);
        seen.push_back(h.address());
    }
    CHECK(seen == std::vector<std::size_t>{1, 2, 0, 1});

    // Address 1 answers: from now on everything goes there, also resends.
    h.on_datagram(srv.challenge(), t);
    auto connect = only_packet(h);
    CHECK(h.address() == 1);
    t += 1s;
    h.on_timer(t);
    CHECK(only_packet(h) == connect);
    CHECK(h.address() == 1);

    h.on_datagram(srv.accept(connect), t);
    auto finish = only_packet(h);
    t += 1s;
    h.on_timer(t);
    CHECK(only_packet(h) == finish);
    CHECK(h.address() == 1);
    h.on_datagram(srv.welcome(finish), t);
    CHECK(h.state() == State::done);
    CHECK(h.address() == 1);
}

TEST_CASE("handshake: one address never rotates, and the resend limit is the same") {
    auto me = noise::Keypair::generate();
    handshake::Handshake h({me, std::nullopt, proto::Mode::connect, ""});
    auto t = Clock::time_point{} + 100s;
    h.start(t);
    h.take_outgoing();
    for (int i = 0; i < handshake::max_resends; i++) {
        t += 1s;
        h.on_timer(t);
        CHECK(h.take_outgoing().size() == 1);
        CHECK(h.address() == 0);
    }
    t += 1s;
    h.on_timer(t);
    CHECK(h.failure() == handshake::Failure::timeout);
}

TEST_CASE("address order: IPv4 first, then IPv6, otherwise as given") {
    auto addr = [](const char* text, bool v6) {
        net::Address a;
        a.text = text;
        a.ipv6 = v6;
        return a;
    };
    std::vector<net::Address> list = {addr("[::1]", true), addr("10.0.0.1", false), addr("[fe80::1]", true),
                                      addr("10.0.0.2", false)};
    net::order_ipv4_first(list);
    std::vector<std::string> texts;
    for (const auto& a : list) texts.push_back(a.text);
    CHECK(texts == std::vector<std::string>{"10.0.0.1", "10.0.0.2", "[::1]", "[fe80::1]"});
}
