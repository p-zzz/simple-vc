#pragma once
// The client side of the handshake (protocol section 7.4 and 7.8):
//
//   HELLO -> CHALLENGE -> CONNECT -> ACCEPT -> FINISH -> WELCOME (or REJECT)
//
// This class only decides; it does no input or output and never waits. The
// owner sends what take_outgoing() returns, feeds every datagram from the
// server to on_datagram() and calls on_timer() when deadline() has passed.
// That keeps it easy to test with a fake clock.
//
// Enrolling needs the password key K_pw, which depends on the salt in
// CHALLENGE and takes about half a second to compute. The handshake stops in
// State::need_password_key until the owner calls provide_password_key(); it
// does not compute it itself, so it never blocks the thread that runs it.

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "crypto/noise.hpp"
#include "proto/handshake.hpp"
#include "session/session.hpp"

namespace handshake {

using Clock = std::chrono::steady_clock;

// Section 7.8: resend after 1 s without a reply, at most 5 times, then give up.
inline constexpr auto resend_after = std::chrono::seconds(1);
inline constexpr int  max_resends  = 5;

struct Options {
    noise::Keypair identity;                  // our long-term key
    std::optional<noise::Key> pinned_server;  // set: the server must have this key
    proto::Mode mode = proto::Mode::connect;  // enroll: first time on this server
    std::string name;                         // enroll only
    // How many server addresses the name resolved to. With more than one,
    // every HELLO resend goes to the next address (see address()).
    std::size_t address_count = 1;
};

enum class State { idle, wait_challenge, need_password_key, wait_accept, wait_welcome, done, failed };

enum class Failure {
    none,
    timeout,           // no reply after all resends
    rejected,          // REJECT; see reject_reason()
    identity_changed,  // the server's key is not the pinned one
    bad_server_proof,  // enrolling: the server does not know the password (impostor?)
    protocol_error,    // a reply that cannot be right (bad ACCEPT, bad WELCOME)
    bad_name,          // our own name is invalid; nothing was sent
};
const char* failure_text(Failure f);

struct Result {
    std::unique_ptr<session::Session> session;   // WELCOME already went through it
    proto::Welcome welcome{};
    noise::Key server_key{};                     // the server's long-term key, to pin
};

class Handshake {
public:
    explicit Handshake(Options options);

    void start(Clock::time_point now);
    void on_datagram(std::span<const std::uint8_t> pkt, Clock::time_point now);
    void on_timer(Clock::time_point now);
    // The password key for the salt that salt() returns.
    void provide_password_key(const noise::Key& kpw, Clock::time_point now);

    State state() const { return state_; }
    // When on_timer() wants to be called next; nullopt when nothing is pending.
    std::optional<Clock::time_point> deadline() const;
    // Packets to send now, oldest first. Clears the list.
    std::vector<noise::Bytes> take_outgoing();

    // Index (0 to address_count - 1) of the server address the packets from
    // take_outgoing() must go to. It starts at 0 and moves on by one with
    // every HELLO resend, wrapping around, so a dead address (an IPv6 route
    // that goes nowhere, an old DNS entry) does not use up all the tries.
    // Once a CHALLENGE came back it never changes again: the cookie is bound
    // to the address that answered.
    std::size_t address() const { return address_; }

    const proto::Salt& salt() const { return salt_; }
    Failure failure() const { return failure_; }
    std::uint8_t reject_reason() const { return reject_reason_; }
    // The server key seen in message 2 (for the "identity changed" message).
    const std::optional<noise::Key>& server_key() const { return server_key_; }
    // Only once, when state() is done.
    Result take_result() { return std::move(result_); }

private:
    void send(noise::Bytes pkt, Clock::time_point now);
    void send_connect(Clock::time_point now);
    void handle_challenge(std::span<const std::uint8_t> pkt, Clock::time_point now);
    void handle_accept(std::span<const std::uint8_t> pkt, Clock::time_point now);
    void handle_welcome(std::span<const std::uint8_t> pkt);
    void fail(Failure f);

    Options opt_;
    State state_ = State::idle;
    Failure failure_ = Failure::none;
    std::uint8_t reject_reason_ = 0;

    noise::HandshakeXX noise_;
    noise::Bytes msg1_;                  // made once, the same in every CONNECT
    noise::Bytes cookie_;
    proto::Salt salt_{};
    std::optional<noise::Key> kpw_;
    std::optional<noise::Key> server_key_;

    noise::Bytes last_sent_;             // what a resend repeats
    Clock::time_point sent_at_{};
    int resends_ = 0;
    std::size_t address_ = 0;
    std::vector<noise::Bytes> outgoing_;

    Result result_;
};

}   // namespace handshake
