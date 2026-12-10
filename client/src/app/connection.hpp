#pragma once
// One connection to a server, from the first HELLO to BYE: the handshake, the
// session, the PING heartbeat and the reconnect after 10 s of silence.
//
// Single-threaded and event-driven: the owning thread (the network thread in
// the app, main() in svc_cli) calls poll(), which blocks in the socket until
// a datagram arrives or the next timer is due, and reports what happened to a
// Listener. Nothing here spins.
//
// Enrolling runs Argon2id (about half a second) inside poll(). That is why
// poll() must not run on the UI thread.

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "crypto/noise.hpp"
#include "handshake/handshake.hpp"
#include "net/udp_socket.hpp"
#include "proto/handshake.hpp"
#include "proto/proto.hpp"
#include "session/session.hpp"

namespace app {

using Clock = std::chrono::steady_clock;

// Section 7.8 and 8.
inline constexpr auto ping_every     = std::chrono::seconds(2);
inline constexpr auto silence_limit  = std::chrono::seconds(10);
inline constexpr auto retry_pause    = std::chrono::seconds(2);   // between reconnect attempts

struct ConnectOptions {
    std::string host;
    std::uint16_t port = 24682;
    noise::Keypair identity;
    std::optional<noise::Key> pinned_server;   // from the servers file
    proto::Mode mode = proto::Mode::connect;
    std::string name;                          // enroll only
    std::string password;                      // enroll only; kept in memory, wiped after use
};

enum class Status { idle, connecting, connected, reconnecting, failed };
const char* status_name(Status s);

// What the connection reports. Called from inside poll(), on its thread.
class Listener {
public:
    virtual ~Listener() = default;
    virtual void on_status(Status, const std::string& /*text*/) {}
    // After every WELCOME (also after a reconnect). enrolled: this was the
    // first enrollment and server_key should now be pinned.
    virtual void on_connected(const proto::Welcome&, const noise::Key& /*server_key*/, bool /*enrolled*/) {}
    virtual void on_pong(std::uint32_t /*token*/, std::chrono::microseconds /*rtt*/) {}
    virtual void on_roster(const std::vector<proto::RosterEntry>&) {}
    // opus points into a buffer that is reused: copy it if you keep it.
    virtual void on_voice(std::uint16_t /*speaker*/, const proto::Voice&) {}
};

class Connection {
public:
    explicit Connection(Listener& listener);
    ~Connection();

    // Opens the socket and starts the handshake. False (and error) only for
    // problems that need no network: a bad name, an unresolvable host.
    bool start(ConnectOptions options, std::string& error);

    // Waits up to max_wait for traffic or a timer, handles everything that
    // is ready, and returns. Returns early when something happened.
    void poll(std::chrono::milliseconds max_wait);

    // The room we are in; sends a PING at once (that is how the server learns it).
    void set_room(std::uint8_t room);
    // One VOICE packet. False if not connected.
    bool send_voice(std::uint16_t seq, std::uint8_t flags, std::span<const std::uint8_t> opus);
    // Sends BYE (if connected) and stops. The connection can be started again.
    void stop();
    // A PING now (svc_cli's "ping" command). Returns its token.
    std::optional<std::uint32_t> ping_now();

    Status status() const { return status_; }
    const std::string& status_text() const { return status_text_; }
    // Valid while connected.
    const proto::Welcome& welcome() const { return welcome_; }
    std::uint8_t room() const { return room_; }
    std::optional<std::chrono::microseconds> last_rtt() const { return last_rtt_; }
    // Set when the handshake failed: what went wrong.
    handshake::Failure failure() const { return failure_; }
    std::uint8_t reject_reason() const { return reject_reason_; }
    // The server key from the last handshake (also the "changed" key).
    const std::optional<noise::Key>& seen_server_key() const { return seen_server_key_; }

private:
    void set_status(Status s, std::string text);
    void begin_handshake(Clock::time_point now);
    void handshake_finished(Clock::time_point now);
    void handshake_failed(Clock::time_point now);
    void handle_datagram(std::span<const std::uint8_t> pkt, Clock::time_point now);
    void handle_session_packet(std::span<const std::uint8_t> pkt, Clock::time_point now);
    void run_timers(Clock::time_point now);
    void flush_handshake_output();
    // Opens the socket on addresses_[index] unless it is already open there.
    void use_address(std::size_t index);
    void lose_connection(Clock::time_point now, const std::string& why);
    bool send_session(proto::Type type, std::span<const std::uint8_t> payload);
    std::optional<std::uint32_t> send_ping(Clock::time_point now);
    void wipe_password();
    Clock::time_point next_deadline(Clock::time_point now) const;

    Listener& listener_;
    ConnectOptions opt_;
    net::UdpSocket socket_;
    std::vector<net::Address> addresses_;   // IPv4 first, then IPv6
    std::optional<std::size_t> socket_address_;   // which one socket_ is open on
    bool running_ = false;                  // between start() and stop()/failure
    Status status_ = Status::idle;
    std::string status_text_;

    std::unique_ptr<handshake::Handshake> hs_;
    // K_pw for the last salt, so a retry does not run Argon2id again.
    std::optional<std::pair<proto::Salt, noise::Key>> kpw_cache_;
    int try_again_count_ = 0;
    bool ever_connected_ = false;   // decides between "failed" and "reconnecting"
    std::optional<Clock::time_point> retry_at_;

    std::unique_ptr<session::Session> session_;
    proto::Welcome welcome_{};
    std::uint8_t room_ = 0;
    Clock::time_point last_rx_{};
    Clock::time_point next_ping_{};

    // Recent PINGs, to match PONGs and measure the round trip.
    struct SentPing { std::uint32_t token = 0; Clock::time_point at{}; bool used = true; };
    std::array<SentPing, 4> pings_{};
    std::size_t ping_slot_ = 0;
    std::optional<std::chrono::microseconds> last_rtt_;

    handshake::Failure failure_ = handshake::Failure::none;
    std::uint8_t reject_reason_ = 0;
    std::optional<noise::Key> seen_server_key_;

    // Buffers reused for every packet: no allocation per datagram.
    std::array<std::uint8_t, proto::max_datagram + 1> rx_{};
    std::array<std::uint8_t, proto::max_datagram> plain_{};
    std::array<std::uint8_t, proto::max_datagram> tx_{};
    std::vector<proto::RosterEntry> roster_;
};

}   // namespace app
