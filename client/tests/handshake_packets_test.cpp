// Handshake packet parsers and builders, VOICE builder, frame_seq order and
// name validation.

#include <doctest.h>

#include <string>

#include "proto/handshake.hpp"
#include "proto/name.hpp"
#include "proto/proto.hpp"

using B = std::vector<std::uint8_t>;

TEST_CASE("type values match protocol section 3") {
    CHECK(static_cast<int>(proto::Type::hello) == 0x01);
    CHECK(static_cast<int>(proto::Type::challenge) == 0x02);
    CHECK(static_cast<int>(proto::Type::reject) == 0x04);
    CHECK(static_cast<int>(proto::Type::connect) == 0x05);
    CHECK(static_cast<int>(proto::Type::accept) == 0x06);
    CHECK(static_cast<int>(proto::Type::finish) == 0x07);
    CHECK(static_cast<int>(proto::Type::voice) == 0x10);
    CHECK(static_cast<int>(proto::Type::ping) == 0x11);
    CHECK(static_cast<int>(proto::Type::pong) == 0x12);
    CHECK(static_cast<int>(proto::Type::bye) == 0x13);
    CHECK(static_cast<int>(proto::Type::roster) == 0x14);
    CHECK(static_cast<int>(proto::Type::welcome) == 0x15);
}

TEST_CASE("HELLO") {
    auto h = proto::build_hello();
    CHECK(h.size() == 128);
    CHECK(h[0] == 0x01);
    CHECK(h[1] == 1);
    for (std::size_t i = 2; i < h.size(); i++) CHECK(h[i] == 0);
}

TEST_CASE("CHALLENGE") {
    B pkt = {0x02, 3, 0xAA, 0xBB, 0xCC};
    for (int i = 0; i < 16; i++) pkt.push_back(static_cast<std::uint8_t>(i));
    proto::Challenge c;
    REQUIRE(proto::parse_challenge(pkt, c) == proto::Error::ok);
    CHECK(B(c.cookie.begin(), c.cookie.end()) == B{0xAA, 0xBB, 0xCC});
    CHECK(c.salt[0] == 0);
    CHECK(c.salt[15] == 15);

    // Every prefix fails, and one byte too many fails.
    for (std::size_t n = 0; n < pkt.size(); n++) {
        CHECK(proto::parse_challenge(std::span(pkt.data(), n), c) != proto::Error::ok);
    }
    auto longer = pkt;
    longer.push_back(0);
    CHECK(proto::parse_challenge(longer, c) == proto::Error::too_long);
    auto wrong = pkt;
    wrong[0] = 0x04;
    CHECK(proto::parse_challenge(wrong, c) == proto::Error::wrong_type);
    // An empty cookie is still a well-formed CHALLENGE.
    B empty = {0x02, 0};
    empty.resize(18, 7);
    CHECK(proto::parse_challenge(empty, c) == proto::Error::ok);
    CHECK(c.cookie.empty());
}

TEST_CASE("CONNECT") {
    B cookie(20, 0x11), msg1(32, 0x22);
    auto p = proto::build_connect(cookie, msg1);
    REQUIRE(p.size() == 1 + 1 + 20 + 32);
    CHECK(p[0] == 0x05);
    CHECK(p[1] == 20);
    CHECK(p[2] == 0x11);
    CHECK(p[22] == 0x22);
    CHECK(proto::build_connect(B(256), msg1).empty());
    CHECK(proto::build_connect(cookie, B(31)).empty());
}

TEST_CASE("ACCEPT") {
    B pkt(97, 0x33);
    pkt[0] = 0x06;
    std::span<const std::uint8_t> msg2;
    REQUIRE(proto::parse_accept(pkt, msg2) == proto::Error::ok);
    CHECK(msg2.size() == 96);
    CHECK(proto::parse_accept(std::span(pkt.data(), 96), msg2) == proto::Error::too_short);
    pkt.push_back(0);
    CHECK(proto::parse_accept(pkt, msg2) == proto::Error::too_long);
    CHECK(proto::parse_accept(B{}, msg2) == proto::Error::too_short);
    CHECK(proto::parse_accept(B{0x02}, msg2) == proto::Error::wrong_type);
}

TEST_CASE("FINISH and its payload") {
    proto::Proof proof;
    proof.fill(0x44);
    auto login = proto::build_finish_payload(proto::Mode::connect, "", proof);
    CHECK(login == B{0, 0});
    auto enroll = proto::build_finish_payload(proto::Mode::enroll, "bob", proof);
    REQUIRE(enroll.size() == 2 + 3 + 32);
    CHECK(enroll[0] == 1);
    CHECK(enroll[1] == 3);
    CHECK(enroll[2] == 'b');
    CHECK(enroll[5] == 0x44);
    CHECK(proto::build_finish_payload(proto::Mode::enroll, "", proof).empty());
    CHECK(proto::build_finish_payload(proto::Mode::enroll, std::string(33, 'x'), proof).empty());

    // msg3 is 48 + payload + 16: 66 to 130 bytes.
    CHECK(proto::build_finish(B(66)).size() == 67);
    CHECK(proto::build_finish(B(66))[0] == 0x07);
    CHECK(proto::build_finish(B(130)).size() == 131);
    CHECK(proto::build_finish(B(65)).empty());
    CHECK(proto::build_finish(B(131)).empty());
}

TEST_CASE("REJECT") {
    std::uint8_t r = 0;
    REQUIRE(proto::parse_reject(B{0x04, 0x06}, r) == proto::Error::ok);
    CHECK(r == 6);
    CHECK(std::string(proto::reason_name(r)) == "bad_password");
    CHECK(proto::parse_reject(B{0x04}, r) == proto::Error::too_short);
    CHECK(proto::parse_reject(B{0x04, 1, 2}, r) == proto::Error::too_long);
    CHECK(proto::parse_reject(B{0x02, 1}, r) == proto::Error::wrong_type);
    // Every reason has a name and a sentence; unknown ones too.
    for (int i = 1; i <= 9; i++) {
        CHECK(std::string(proto::reason_name(static_cast<std::uint8_t>(i))) != "unknown");
        CHECK(std::string(proto::reason_text(static_cast<std::uint8_t>(i))).size() > 10);
    }
    CHECK(std::string(proto::reason_name(0x42)) == "unknown");
}

TEST_CASE("WELCOME payload") {
    B w = {0x00, 0x03, 0x00, 0x00, 0x7D, 0x00, 32, 4};
    proto::Welcome out;
    REQUIRE(proto::parse_welcome(w, out) == proto::Error::ok);
    CHECK(out.id == 3);
    CHECK(out.max_bitrate == 32000);
    CHECK(out.max_clients == 32);
    CHECK(out.rooms == 4);
    CHECK_FALSE(out.has_proof);
    w.resize(40, 0x55);
    REQUIRE(proto::parse_welcome(w, out) == proto::Error::ok);
    CHECK(out.has_proof);
    CHECK(out.proof[31] == 0x55);
    for (std::size_t n : {0u, 7u, 9u, 39u, 41u}) {
        CHECK(proto::parse_welcome(B(n), out) == proto::Error::bad_length);
    }
}

TEST_CASE("VOICE builder round trip") {
    B opus = {0xDE, 0xAD};
    std::array<std::uint8_t, 16> buf{};
    std::size_t n = proto::write_voice(buf, proto::Voice{0x1234, proto::flag_end, opus});
    REQUIRE(n == 5);
    proto::Voice v{};
    REQUIRE(proto::parse_voice(std::span(buf.data(), n), v) == proto::Error::ok);
    CHECK(v.seq == 0x1234);
    CHECK(v.flags == proto::flag_end);
    CHECK(B(v.opus.begin(), v.opus.end()) == opus);
    CHECK(proto::write_voice(std::span(buf.data(), 4), proto::Voice{1, 0, opus}) == 0);
}

TEST_CASE("frame_seq order wraps") {
    CHECK(proto::seq_newer(1, 0));
    CHECK_FALSE(proto::seq_newer(0, 1));
    CHECK_FALSE(proto::seq_newer(5, 5));
    CHECK(proto::seq_newer(0, 65535));        // wrapped: 0 comes after 65535
    CHECK(proto::seq_newer(10, 65530));
    CHECK_FALSE(proto::seq_newer(65535, 0));
    CHECK(proto::seq_newer(32767, 0));        // less than half the range ahead
    CHECK_FALSE(proto::seq_newer(32768, 0));  // exactly half: not newer
    CHECK(proto::seq_diff(0, 65535) == 1);
    CHECK(proto::seq_diff(65535, 0) == -1);
    CHECK(proto::seq_diff(100, 90) == 10);
}

TEST_CASE("name validation, same rules as the server") {
    using proto::NameError;
    CHECK(proto::check_name("alice") == NameError::ok);
    CHECK(proto::check_name("Zoë the 2nd") == NameError::ok);
    CHECK(proto::check_name("日本語") == NameError::ok);
    CHECK(proto::check_name(std::string(32, 'a')) == NameError::ok);
    CHECK(proto::check_name(std::string(33, 'a')) == NameError::too_long);
    // 32 bytes is the limit, not 32 characters: 11 x 3-byte characters is 33 bytes.
    std::string cjk;
    for (int i = 0; i < 11; i++) cjk += "日";
    CHECK(proto::check_name(cjk) == NameError::too_long);
    CHECK(proto::check_name("") == NameError::empty);
    CHECK(proto::check_name("\xff\xfe") == NameError::not_utf8);
    CHECK(proto::check_name("bad\nname") == NameError::control_char);
    CHECK(proto::check_name("tab\there") == NameError::control_char);
    CHECK(proto::check_name("del\x7f") == NameError::control_char);
    CHECK(proto::check_name("c1\xc2\x85x") == NameError::control_char);   // U+0085
    CHECK(proto::check_name(" alice") == NameError::edge_space);
    CHECK(proto::check_name("alice ") == NameError::edge_space);
    CHECK(proto::check_name("alice\xc2\xa0") == NameError::edge_space);      // no-break space
    CHECK(proto::check_name("\xe3\x80\x80x") == NameError::edge_space);      // ideographic space
    CHECK(proto::check_name("a b") == NameError::ok);                        // inside is fine
}
