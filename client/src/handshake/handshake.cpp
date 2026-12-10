#include "handshake/handshake.hpp"

#include <array>
#include <string_view>
#include <utility>

#include <sodium.h>

#include "crypto/auth.hpp"
#include "proto/name.hpp"

namespace handshake {

namespace {

constexpr std::string_view prologue = "svc-voice-1";

noise::View prologue_view() {
    return {reinterpret_cast<const std::uint8_t*>(prologue.data()), prologue.size()};
}

}   // namespace

const char* failure_text(Failure f) {
    switch (f) {
        case Failure::none:             return "no error";
        case Failure::timeout:          return "The server does not answer.";
        case Failure::rejected:         return "The server refused the connection.";
        case Failure::identity_changed:
            return "The server's identity has changed. This can be an attacker, or the server "
                   "was reinstalled. Ask the server's owner before you forget the old key.";
        case Failure::bad_server_proof:
            return "The server could not prove that it knows the password. It may not be the "
                   "real server. Nothing was saved.";
        case Failure::protocol_error:   return "The server sent something invalid.";
        case Failure::bad_name:         return "The name is not valid.";
    }
    return "?";
}

Handshake::Handshake(Options options)
    : opt_(std::move(options)),
      noise_(noise::HandshakeXX::Role::initiator, opt_.identity, prologue_view()) {}

void Handshake::start(Clock::time_point now) {
    if (state_ != State::idle) return;
    if (opt_.mode == proto::Mode::enroll && proto::check_name(opt_.name) != proto::NameError::ok) {
        fail(Failure::bad_name);
        return;
    }
    // Noise message 1 is just our fresh ephemeral key. Make it once, so a
    // repeated CONNECT is byte-identical and the server answers it with the
    // same ACCEPT (section 7.7).
    auto m1 = noise_.write_message({});
    if (!m1) {
        fail(Failure::protocol_error);
        return;
    }
    msg1_ = std::move(*m1);
    state_ = State::wait_challenge;
    send(proto::build_hello(), now);
}

void Handshake::send(noise::Bytes pkt, Clock::time_point now) {
    last_sent_ = pkt;
    sent_at_ = now;
    resends_ = 0;
    outgoing_.push_back(std::move(pkt));
}

std::vector<noise::Bytes> Handshake::take_outgoing() {
    return std::exchange(outgoing_, {});
}

std::optional<Clock::time_point> Handshake::deadline() const {
    switch (state_) {
        case State::wait_challenge:
        case State::wait_accept:
        case State::wait_welcome:
            return sent_at_ + resend_after;
        default:
            return std::nullopt;
    }
}

void Handshake::on_timer(Clock::time_point now) {
    auto d = deadline();
    if (!d || now < *d) return;
    if (resends_ >= max_resends) {
        fail(Failure::timeout);
        return;
    }
    resends_++;
    sent_at_ = now;
    // Only HELLO moves on: no reply to it may mean the address is dead. A
    // later message is resent to the address that already answered.
    if (state_ == State::wait_challenge && opt_.address_count > 1) {
        address_ = (address_ + 1) % opt_.address_count;
    }
    outgoing_.push_back(last_sent_);
}

void Handshake::fail(Failure f) {
    state_ = State::failed;
    failure_ = f;
    outgoing_.clear();
    if (kpw_) sodium_memzero(kpw_->data(), kpw_->size());
}

void Handshake::on_datagram(std::span<const std::uint8_t> pkt, Clock::time_point now) {
    if (pkt.empty()) return;
    switch (state_) {
        case State::idle:
        case State::done:
        case State::failed:
            return;
        default:
            break;
    }

    // REJECT is not authenticated (section 7.5): anyone who can fake the
    // server's address can send one. It can only stop this attempt, which is
    // all that happens here.
    if (pkt[0] == static_cast<std::uint8_t>(proto::Type::reject)) {
        std::uint8_t reason = 0;
        if (proto::parse_reject(pkt, reason) == proto::Error::ok) {
            reject_reason_ = reason;
            fail(Failure::rejected);
        }
        return;
    }

    switch (state_) {
        case State::wait_challenge:
        case State::wait_accept:   // a new CHALLENGE here means our cookie was too old
            if (pkt[0] == static_cast<std::uint8_t>(proto::Type::challenge)) handle_challenge(pkt, now);
            if (state_ == State::wait_accept && pkt[0] == static_cast<std::uint8_t>(proto::Type::accept)) {
                handle_accept(pkt, now);
            }
            return;
        case State::wait_welcome:
            if (pkt[0] == static_cast<std::uint8_t>(proto::Type::welcome)) handle_welcome(pkt);
            // Anything else (a repeated ACCEPT, a ROSTER that overtook the
            // WELCOME) is ignored; the ROSTER comes again within 5 s.
            return;
        default:
            return;   // need_password_key: wait for the owner
    }
}

void Handshake::handle_challenge(std::span<const std::uint8_t> pkt, Clock::time_point now) {
    proto::Challenge ch;
    if (proto::parse_challenge(pkt, ch) != proto::Error::ok) return;
    bool resend_count_kept = state_ == State::wait_accept;
    int resends = resends_;

    // Always use the newest cookie (section 7.8).
    cookie_.assign(ch.cookie.begin(), ch.cookie.end());
    bool salt_changed = ch.salt != salt_;
    salt_ = ch.salt;

    if (opt_.mode == proto::Mode::enroll && (!kpw_ || salt_changed)) {
        kpw_.reset();
        state_ = State::need_password_key;
        return;
    }
    send_connect(now);
    // A server that answers every CONNECT with a CHALLENGE must not keep us
    // going forever: those CHALLENGEs count like silent resends.
    if (resend_count_kept) resends_ = resends + 1;
}

void Handshake::provide_password_key(const noise::Key& kpw, Clock::time_point now) {
    if (state_ != State::need_password_key) return;
    kpw_ = kpw;
    send_connect(now);
}

void Handshake::send_connect(Clock::time_point now) {
    auto pkt = proto::build_connect(cookie_, msg1_);
    if (pkt.empty()) {
        fail(Failure::protocol_error);   // a cookie longer than 255 bytes cannot come from a CHALLENGE
        return;
    }
    state_ = State::wait_accept;
    send(std::move(pkt), now);
}

void Handshake::handle_accept(std::span<const std::uint8_t> pkt, Clock::time_point now) {
    std::span<const std::uint8_t> msg2;
    if (proto::parse_accept(pkt, msg2) != proto::Error::ok) return;   // malformed: ignore, wait for a resend

    if (!noise_.read_message(msg2)) {
        // Our Noise state is dead now. Only a forged or damaged ACCEPT can do
        // this; the owner may start a new handshake.
        fail(Failure::protocol_error);
        return;
    }
    server_key_ = noise_.remote_static();

    // The pin check comes before we reveal anything (our key is only sent in
    // message 3). Section 7.8: if the key changed, stop and tell the person.
    if (opt_.pinned_server && sodium_memcmp(opt_.pinned_server->data(), server_key_->data(), noise::key_len) != 0) {
        fail(Failure::identity_changed);
        return;
    }

    proto::Proof proof{};
    if (opt_.mode == proto::Mode::enroll) proof = auth::client_proof(*kpw_, noise_.handshake_hash());   // h2
    auto payload = proto::build_finish_payload(opt_.mode, opt_.mode == proto::Mode::enroll ? opt_.name : "", proof);
    auto msg3 = payload.empty() ? std::nullopt : noise_.write_message(payload);
    auto finish = msg3 ? proto::build_finish(*msg3) : noise::Bytes{};
    if (finish.empty() || !noise_.finished()) {
        fail(Failure::protocol_error);
        return;
    }

    noise::Key c2s, s2c;
    noise_.split(c2s, s2c);
    result_.session = std::make_unique<session::Session>(c2s, s2c);
    result_.server_key = *server_key_;
    sodium_memzero(c2s.data(), c2s.size());
    sodium_memzero(s2c.data(), s2c.size());

    state_ = State::wait_welcome;
    send(std::move(finish), now);
}

void Handshake::handle_welcome(std::span<const std::uint8_t> pkt) {
    std::array<std::uint8_t, proto::max_datagram> plain;
    std::size_t plain_len = 0;
    proto::Header hdr{};
    // A packet that does not decrypt may be forged or damaged: ignore it and
    // let the FINISH resend fetch the real WELCOME.
    if (result_.session->open(pkt, hdr, plain, plain_len) != session::OpenError::ok) return;

    proto::Welcome w;
    if (hdr.id != 0 || hdr.counter != 0 ||
        proto::parse_welcome(std::span(plain.data(), plain_len), w) != proto::Error::ok || w.id == 0 ||
        w.rooms == 0) {
        fail(Failure::protocol_error);
        return;
    }
    if (opt_.mode == proto::Mode::enroll) {
        // The server proof is what tells a first-time client that it reached
        // the real server (section 7.6). Without it, trust nothing.
        if (!w.has_proof || !auth::proofs_equal(w.proof, auth::server_proof(*kpw_, noise_.handshake_hash()))) {
            fail(Failure::bad_server_proof);
            return;
        }
    }
    result_.welcome = w;
    if (kpw_) sodium_memzero(kpw_->data(), kpw_->size());
    state_ = State::done;
}

}   // namespace handshake
