// Session packets (seal/open, nonce layout, wrong keys) and the replay window.

#include <doctest.h>

#include <array>

#include "session/replay.hpp"
#include "session/session.hpp"
#include "test_util.hpp"

using testutil::key;
using testutil::vec;

namespace {

std::vector<std::uint8_t> seal(session::Session& s, proto::Type t, std::uint16_t id,
                               const std::vector<std::uint8_t>& payload) {
    std::array<std::uint8_t, proto::max_datagram> out;
    std::size_t n = s.seal(t, id, payload, out);
    return {out.begin(), out.begin() + static_cast<std::ptrdiff_t>(n)};
}

struct Opened {
    session::OpenError err;
    proto::Header hdr{};
    std::vector<std::uint8_t> plain;
};

Opened open(session::Session& s, const std::vector<std::uint8_t>& pkt) {
    std::array<std::uint8_t, proto::max_datagram> plain;
    Opened o;
    std::size_t len = 0;
    o.err = s.open(pkt, o.hdr, plain, len);
    if (o.err == session::OpenError::ok) o.plain.assign(plain.begin(), plain.begin() + static_cast<std::ptrdiff_t>(len));
    return o;
}

}   // namespace

TEST_CASE("session: the server's WELCOME (Go) opens, with the right nonce layout") {
    // Our receive key is the server's send key.
    session::Session client(key(vec("key_c2s")), key(vec("key_s2c")));
    auto o = open(client, vec("welcome_packet"));
    REQUIRE(o.err == session::OpenError::ok);
    CHECK(o.hdr.type == proto::Type::welcome);
    CHECK(o.hdr.id == 0);
    CHECK(o.hdr.counter == 0);
    CHECK(o.plain == vec("welcome_payload"));
}

TEST_CASE("session: our packets are byte-identical to Go's") {
    session::Session client(key(vec("key_c2s")), key(vec("key_s2c")));
    // Counter 420 has different bytes big- and little-endian, so a nonce
    // built from the header bytes would not match.
    std::array<std::uint8_t, proto::max_datagram> scratch;
    for (int i = 0; i < 420; i++) REQUIRE(client.seal(proto::Type::ping, 3, {}, scratch) > 0);
    CHECK(seal(client, proto::Type::ping, 3, vec("ping_payload")) == vec("ping_packet"));
}

TEST_CASE("session: seal then open, both directions") {
    noise::Key a{}, b{};
    a[0] = 1;
    b[0] = 2;
    session::Session client(a, b);
    session::Session server(b, a);
    for (int i = 0; i < 5; i++) {
        auto pkt = seal(client, proto::Type::voice, 7, {0, 1, 0, 0xAA});
        CHECK(pkt.size() == 11 + 4 + 16);
        auto o = open(server, pkt);
        REQUIRE(o.err == session::OpenError::ok);
        CHECK(o.hdr.counter == static_cast<std::uint64_t>(i));   // starts at 0, up by one
        CHECK(o.hdr.id == 7);
        CHECK(o.plain == std::vector<std::uint8_t>{0, 1, 0, 0xAA});
    }
    // An empty payload (BYE) is the smallest packet: 27 bytes.
    auto bye = seal(server, proto::Type::bye, 0, {});
    CHECK(bye.size() == 27);
    CHECK(open(client, bye).err == session::OpenError::ok);
}

TEST_CASE("session: what must fail") {
    noise::Key a{}, b{};
    a[0] = 1;
    b[0] = 2;
    session::Session client(a, b);
    session::Session server(b, a);
    auto pkt = seal(client, proto::Type::ping, 3, {1, 2, 3, 4, 0});

    SUBCASE("wrong key") {
        noise::Key c{};
        c[0] = 3;
        session::Session other(c, c);
        CHECK(open(other, pkt).err == session::OpenError::bad_auth);
    }
    SUBCASE("own key in the wrong direction") {
        CHECK(open(client, pkt).err == session::OpenError::bad_auth);
    }
    SUBCASE("header changed: type, id, counter are authenticated") {
        for (std::size_t i : {0u, 2u, 10u}) {
            auto bad = pkt;
            bad[i] ^= (i == 0 ? 0x02 : 0x01);   // stays a session type
            CHECK(open(server, bad).err == session::OpenError::bad_auth);
        }
    }
    SUBCASE("tag changed") {
        auto bad = pkt;
        bad.back() ^= 1;
        CHECK(open(server, bad).err == session::OpenError::bad_auth);
    }
    SUBCASE("too short, too long, handshake type") {
        CHECK(open(server, std::vector<std::uint8_t>(26, 0x10)).err == session::OpenError::malformed);
        CHECK(open(server, std::vector<std::uint8_t>(1201, 0x10)).err == session::OpenError::malformed);
        auto hs = pkt;
        hs[0] = 0x05;
        CHECK(open(server, hs).err == session::OpenError::malformed);
    }
    SUBCASE("replay") {
        CHECK(open(server, pkt).err == session::OpenError::ok);
        CHECK(open(server, pkt).err == session::OpenError::replayed);
    }
    SUBCASE("a forged packet does not move the window") {
        auto later = seal(client, proto::Type::ping, 3, {1, 2, 3, 4, 0});   // counter 1
        auto forged = later;
        forged.back() ^= 1;
        CHECK(open(server, forged).err == session::OpenError::bad_auth);
        CHECK(open(server, pkt).err == session::OpenError::ok);     // 0 still fine
        CHECK(open(server, later).err == session::OpenError::ok);   // 1 still fine
    }
}

TEST_CASE("replay window") {
    session::ReplayWindow w;

    SUBCASE("counter 0 is valid before anything was seen") {
        CHECK(w.check(0));
        w.accept(0);
        CHECK_FALSE(w.check(0));
        CHECK(w.check(1));
    }
    SUBCASE("in order") {
        for (std::uint64_t c = 0; c < 200; c++) {
            CHECK(w.check(c));
            w.accept(c);
            CHECK_FALSE(w.check(c));
        }
    }
    SUBCASE("out of order inside the window") {
        w.accept(10);
        CHECK(w.check(5));
        w.accept(5);
        CHECK_FALSE(w.check(5));
        CHECK(w.check(6));
        w.accept(12);
        CHECK_FALSE(w.check(10));
        CHECK_FALSE(w.check(5));
        CHECK(w.check(11));
    }
    SUBCASE("too old") {
        w.accept(100);
        CHECK(w.check(37));         // 100 - 63: the oldest still in the window
        CHECK_FALSE(w.check(36));   // 100 - 64: outside
        w.accept(37);
        CHECK_FALSE(w.check(37));
    }
    SUBCASE("a big jump clears the window") {
        w.accept(1);
        w.accept(1000);
        CHECK_FALSE(w.check(1));
        CHECK(w.check(999));
        CHECK_FALSE(w.check(1000));
    }
    SUBCASE("huge counters") {
        w.accept(~std::uint64_t{0} - 1);
        CHECK(w.check(~std::uint64_t{0}));
        CHECK_FALSE(w.check(0));
    }
}
