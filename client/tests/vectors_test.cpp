#include <cstddef>
#include <fstream>
#include <span>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <format>

#include "doctest.h"
#include "proto/proto.hpp"

namespace {

std::string trim(std::string s) {
    s.erase(s.find_last_not_of(' ') + 1);
    s.erase(0, s.find_first_not_of(' '));
    return s;
}

std::vector<std::string> split(const std::string& s, char c) {
    std::vector<std::string> out;
    std::istringstream ss(s);
    std::string tok;
    while (getline(ss, tok, c)) {
        out.push_back(tok);
    }
    for (auto& x : out) x = trim(x);
    return out;
}

std::string err_to_string(proto::Error err) {
    switch (err) {
        case proto::Error::ok:          return "ok";
        case proto::Error::too_short:   return "too_short";
        case proto::Error::too_long:    return "too_long";
        case proto::Error::too_many:    return "too_many";
        case proto::Error::not_session: return "not_session";
        case proto::Error::empty_frame: return "empty_frame";
        case proto::Error::bad_name:    return "bad_name";
    }
    return "?";
}

std::string to_hex(std::span<const std::uint8_t> b) {
    std::string out;
    for (auto x : b) {
        out += std::format("{:02X}", x);
    }
    return out;
}

}

std::vector<std::uint8_t> decode_hex(const std::string& s) {
    std::vector<std::uint8_t> out;
    if (s == "-") return out;
    std::istringstream ss(s);
    std::string tok;
    while (ss >> tok) {
        int count = 1;
        std::size_t star = tok.find('*');
        if (star != std::string::npos) {
            count = std::stoi(tok.substr(star + 1));
        }
        for (int i = 1; i <= count; i++) {
            out.push_back(static_cast<std::uint8_t>(std::stoi(tok.substr(0, star), nullptr, 16)));
        }
    }
    return out;
}

std::string parse_case(const std::string& kind, const std::vector<std::uint8_t>& bytes) {
    if (kind == "header") {
        proto::Header h{};
        std::span<const std::uint8_t> rest;
        proto::Error err = proto::parse_header(bytes, h, rest);
        if (err != proto::Error::ok) return std::string("err ") + err_to_string(err);
        std::array<std::uint8_t, 16> buf{};
        std::size_t n = proto::put_header(buf, h);
        CHECK(n == proto::header_len);
        CHECK(std::equal(buf.begin(), buf.begin() + proto::header_len, bytes.begin()));
        return std::format("ok type={} id={} counter={} rest={}",
            static_cast<int>(h.type), h.id, h.counter, rest.size());
    }
    if (kind == "voice") {
        proto::Voice v{};
        proto::Error err = proto::parse_voice(bytes, v);
        if (err != proto::Error::ok) return std::string("err ") + err_to_string(err);
        return std::format("ok seq={} flags={:02X} opus={}", v.seq, v.flags, to_hex(v.opus));
    }
    if (kind == "ping") {
        proto::Ping p{};
        proto::Error err = proto::parse_ping(bytes, p);
        if (err != proto::Error::ok) return std::string("err ") + err_to_string(err);
        std::array<std::uint8_t, 16> buf{};
        std::size_t n = proto::write_ping(buf, p);
        CHECK(n == proto::ping_len);
        CHECK(std::vector<std::uint8_t>(buf.begin(), buf.begin() + n) == bytes);
        return std::format("ok token={} room={}", p.token, p.room);
    }
    if (kind == "pong") {
        proto::Pong p{};
        proto::Error err = proto::parse_pong(bytes, p);
        if (err != proto::Error::ok) return std::string("err ") + err_to_string(err);
        return std::format("ok token={}", p.token);
    }
    if (kind == "bye") {
        proto::Error err = proto::parse_bye(bytes);
        if (err != proto::Error::ok) return std::string("err ") + err_to_string(err);
        return std::format("ok");
    }
    if (kind == "roster") {
        std::vector<proto::RosterEntry> r;
        proto::Error err = proto::parse_roster(bytes, r);
        if (err != proto::Error::ok) return std::string("err ") + err_to_string(err);
        std::string joined;
        for (std::size_t i = 0; i < r.size(); i++) {
            if (i > 0) joined += "; ";
            joined += std::format("id={} room={} name={}", r[i].id, r[i].room,
                to_hex(std::vector<std::uint8_t>(r[i].name.begin(), r[i].name.end())));
        }
        return "ok [" + joined + "]";
    }
    return "unknown kind "+ kind;
}

void test_vectors() {
    std::ifstream f(VECTORS_PATH);
    REQUIRE(f.is_open());
    std::string line;
    int ran = 0;
    while (std::getline(f, line)) {
        line = trim(line);
        if (line.empty() || line.starts_with('#')) continue;
        std::vector<std::string> fields = split(line, '|');
        REQUIRE(fields.size() == 4);
        INFO(fields[1]);
        CHECK(parse_case(fields[0], decode_hex(fields[2])) == fields[3]);
        ran++;
    }
    CHECK(ran > 0);
}


TEST_CASE("decode_hex") {
    CHECK(decode_hex("-").empty());
    CHECK(decode_hex("10 00").size() == 2);
    CHECK(decode_hex("A4*3 10") == std::vector<std::uint8_t>{0xA4, 0xA4, 0xA4, 0x10});
}

TEST_CASE("split") {
    CHECK(split("a | b", '|').size() == 2);
}

TEST_CASE("trim") {
    CHECK(trim("  x ") == "x");
}

TEST_CASE("to_hex") {
    CHECK(to_hex(std::vector<std::uint8_t>{0xDE, 0xAD}) == "DEAD");
    CHECK(to_hex(std::vector<std::uint8_t>{0x0A}) == "0A");
}

TEST_CASE("to_hex_and_back") {
    CHECK(to_hex(decode_hex("DE AD BE EF")) == "DEADBEEF");
}

TEST_CASE("test_vectors") {
    test_vectors();
}

TEST_CASE("is_valid_utf8") {
    CHECK(proto::is_valid_utf8(decode_hex("41 C3 A9")));
    CHECK(proto::is_valid_utf8(decode_hex("F0 9F 98 80")));
    CHECK_FALSE(proto::is_valid_utf8(decode_hex("41 C0 80")));
    CHECK_FALSE(proto::is_valid_utf8(decode_hex("ED A0 80")));
    CHECK_FALSE(proto::is_valid_utf8(decode_hex("E2 82")));
    CHECK(proto::is_valid_utf8(decode_hex("-")));
}
