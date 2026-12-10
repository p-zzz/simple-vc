#include "proto/handshake.hpp"

#include <algorithm>

#include "proto/bytes.hpp"

namespace proto {

const char* reason_name(std::uint8_t reason) {
    switch (static_cast<Reason>(reason)) {
        case Reason::bad_version:       return "bad_version";
        case Reason::server_full:       return "server_full";
        case Reason::not_enrolled:      return "not_enrolled";
        case Reason::banned:            return "banned";
        case Reason::enrollment_closed: return "enrollment_closed";
        case Reason::bad_password:      return "bad_password";
        case Reason::bad_name:          return "bad_name";
        case Reason::too_many_attempts: return "too_many_attempts";
        case Reason::try_again:         return "try_again";
    }
    return "unknown";
}

const char* reason_text(std::uint8_t reason) {
    switch (static_cast<Reason>(reason)) {
        case Reason::bad_version:
            return "The server speaks a different protocol version. Update the app.";
        case Reason::server_full:
            return "The server is full. Try again later.";
        case Reason::not_enrolled:
            return "This server does not know you (yet). Enroll with the server password.";
        case Reason::banned:
            return "You are banned from this server.";
        case Reason::enrollment_closed:
            return "The server does not accept new people right now. Ask its owner.";
        case Reason::bad_password:
            return "The server password is wrong.";
        case Reason::bad_name:
            return "That name is not allowed or someone already uses it. Pick another one.";
        case Reason::too_many_attempts:
            return "Too many failed attempts. Wait a minute and try again.";
        case Reason::try_again:
            return "The server lost the connection attempt. Try again.";
    }
    return "The server refused the connection (unknown reason).";
}

std::vector<std::uint8_t> build_hello() {
    // The padding makes HELLO at least as big as the CHALLENGE that answers
    // it, so the server can never be used to amplify traffic (section 7.5).
    std::vector<std::uint8_t> p(min_hello_len, 0);
    p[0] = static_cast<std::uint8_t>(Type::hello);
    p[1] = protocol_version;
    return p;
}

Error parse_challenge(std::span<const std::uint8_t> pkt, Challenge& out) {
    if (pkt.size() < 2) return Error::too_short;
    if (pkt[0] != static_cast<std::uint8_t>(Type::challenge)) return Error::wrong_type;
    std::size_t cookie_len = pkt[1];
    if (pkt.size() < 2 + cookie_len + salt_len) return Error::too_short;
    if (pkt.size() > 2 + cookie_len + salt_len) return Error::too_long;
    out.cookie = pkt.subspan(2, cookie_len);
    std::copy_n(pkt.begin() + 2 + static_cast<std::ptrdiff_t>(cookie_len), salt_len, out.salt.begin());
    return Error::ok;
}

std::vector<std::uint8_t> build_connect(std::span<const std::uint8_t> cookie,
                                        std::span<const std::uint8_t> msg1) {
    if (cookie.size() > 255 || msg1.size() != msg1_len) return {};
    std::vector<std::uint8_t> p;
    p.reserve(2 + cookie.size() + msg1.size());
    p.push_back(static_cast<std::uint8_t>(Type::connect));
    p.push_back(static_cast<std::uint8_t>(cookie.size()));
    p.insert(p.end(), cookie.begin(), cookie.end());
    p.insert(p.end(), msg1.begin(), msg1.end());
    return p;
}

Error parse_accept(std::span<const std::uint8_t> pkt, std::span<const std::uint8_t>& msg2) {
    if (pkt.empty()) return Error::too_short;
    if (pkt[0] != static_cast<std::uint8_t>(Type::accept)) return Error::wrong_type;
    if (pkt.size() < 1 + msg2_len) return Error::too_short;
    if (pkt.size() > 1 + msg2_len) return Error::too_long;
    msg2 = pkt.subspan(1);
    return Error::ok;
}

std::vector<std::uint8_t> build_finish(std::span<const std::uint8_t> msg3) {
    // The server drops a FINISH outside these bounds without a reply, so
    // refuse to build one: a silent drop would look like a lost packet.
    if (msg3.size() < min_msg3_len || msg3.size() > max_msg3_len) return {};
    std::vector<std::uint8_t> p;
    p.reserve(1 + msg3.size());
    p.push_back(static_cast<std::uint8_t>(Type::finish));
    p.insert(p.end(), msg3.begin(), msg3.end());
    return p;
}

std::vector<std::uint8_t> build_finish_payload(Mode mode, std::string_view name, const Proof& proof) {
    std::vector<std::uint8_t> p;
    if (mode == Mode::connect) {
        // A login carries no name and no proof: the server knows us by key.
        p.push_back(static_cast<std::uint8_t>(Mode::connect));
        p.push_back(0);
        return p;
    }
    if (name.empty() || name.size() > max_name_len) return {};
    p.reserve(2 + name.size() + proof.size());
    p.push_back(static_cast<std::uint8_t>(Mode::enroll));
    p.push_back(static_cast<std::uint8_t>(name.size()));
    p.insert(p.end(), name.begin(), name.end());
    p.insert(p.end(), proof.begin(), proof.end());
    return p;
}

Error parse_reject(std::span<const std::uint8_t> pkt, std::uint8_t& reason) {
    if (pkt.size() < 2) return Error::too_short;
    if (pkt[0] != static_cast<std::uint8_t>(Type::reject)) return Error::wrong_type;
    if (pkt.size() > 2) return Error::too_long;
    reason = pkt[1];
    return Error::ok;
}

Error parse_welcome(std::span<const std::uint8_t> payload, Welcome& out) {
    if (payload.size() != welcome_len && payload.size() != welcome_proof_len) {
        return Error::bad_length;
    }
    out.id          = get_u16(payload.subspan(0, 2));
    out.max_bitrate = get_u32(payload.subspan(2, 4));
    out.max_clients = payload[6];
    out.rooms       = payload[7];
    out.has_proof   = payload.size() == welcome_proof_len;
    out.proof       = {};
    if (out.has_proof) std::copy_n(payload.begin() + welcome_len, proof_len, out.proof.begin());
    return Error::ok;
}

}   // namespace proto
