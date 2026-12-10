#include "app/connection.hpp"

#include <algorithm>
#include <thread>

#include <sodium.h>

#include "crypto/auth.hpp"
#include "proto/name.hpp"

namespace app {

namespace {

// try_again means the server lost our handshake; it is worth a few retries.
constexpr int max_try_again = 3;

}   // namespace

const char* status_name(Status s) {
    switch (s) {
        case Status::idle:         return "idle";
        case Status::connecting:   return "connecting";
        case Status::connected:    return "connected";
        case Status::reconnecting: return "reconnecting";
        case Status::failed:       return "failed";
    }
    return "?";
}

Connection::Connection(Listener& listener) : listener_(listener) {}

Connection::~Connection() {
    wipe_password();
    if (kpw_cache_) sodium_memzero(kpw_cache_->second.data(), noise::key_len);
}

void Connection::set_status(Status s, std::string text) {
    status_ = s;
    status_text_ = std::move(text);
    listener_.on_status(status_, status_text_);
}

void Connection::wipe_password() {
    if (!opt_.password.empty()) sodium_memzero(opt_.password.data(), opt_.password.size());
    opt_.password.clear();
}

bool Connection::start(ConnectOptions options, std::string& error) {
    stop();
    if (options.mode == proto::Mode::enroll) {
        auto e = proto::check_name(options.name);
        if (e != proto::NameError::ok) {
            // The server drops some bad names silently, so check before anything is sent.
            error = proto::name_error_text(e);
            return false;
        }
    }
    opt_ = std::move(options);
    addresses_ = net::resolve(opt_.host, opt_.port, error);
    if (addresses_.empty()) return false;
    running_ = true;

    ever_connected_ = false;
    try_again_count_ = 0;
    failure_ = handshake::Failure::none;
    reject_reason_ = 0;
    room_ = 0;
    kpw_cache_.reset();
    begin_handshake(Clock::now());
    return true;
}

void Connection::begin_handshake(Clock::time_point now) {
    // A new handshake always means new keys and counters from 0 (section 7.8):
    // the old session is thrown away, never continued.
    session_.reset();
    retry_at_.reset();
    if (ever_connected_) {
        // A home server's address may have changed (dynamic DNS): look again.
        // If the lookup fails now, keep the old list and try with that.
        std::string ignored;
        auto fresh = net::resolve(opt_.host, opt_.port, ignored);
        if (!fresh.empty()) {
            addresses_ = std::move(fresh);
            socket_.close();
            socket_address_.reset();
        }
    }
    handshake::Options ho;
    ho.identity = opt_.identity;
    ho.pinned_server = opt_.pinned_server;
    ho.mode = opt_.mode;
    ho.name = opt_.name;
    ho.address_count = addresses_.size();
    hs_ = std::make_unique<handshake::Handshake>(std::move(ho));
    set_status(ever_connected_ ? Status::reconnecting : Status::connecting,
               (ever_connected_ ? "reconnecting to " : "connecting to ") + opt_.host);
    hs_->start(now);
    flush_handshake_output();
    if (hs_->state() == handshake::State::failed) handshake_failed(now);
}

void Connection::use_address(std::size_t index) {
    if (socket_address_ == index && socket_.is_open()) return;
    // A connected UDP socket only hears from its own peer, so a late reply
    // from the previous address is ignored from now on; it would be useless
    // anyway, since the handshake moved on.
    std::string ignored;
    socket_address_ = index;
    if (!socket_.open(addresses_[index], ignored)) socket_.close();
}

void Connection::flush_handshake_output() {
    auto out = hs_->take_outgoing();
    if (out.empty()) return;
    use_address(hs_->address());
    // If this address cannot even be opened (no IPv6 here), the send fails
    // and the next HELLO resend moves on to the next address.
    for (const auto& pkt : out) socket_.send(pkt);
}

void Connection::poll(std::chrono::milliseconds max_wait) {
    if (!running_) {
        // Nothing to do, but the caller asked to wait: do so without spinning.
        std::this_thread::sleep_for(max_wait);
        return;
    }
    auto now = Clock::now();
    run_timers(now);
    if (!running_) return;

    // Round up: rounding down would wake up just before the deadline, find
    // nothing to do and poll again with a zero timeout: a busy loop.
    auto wait = std::chrono::ceil<std::chrono::milliseconds>(next_deadline(now) - now);
    wait = std::clamp(wait, std::chrono::milliseconds(0), max_wait);
    if (!socket_.is_open()) {
        // No usable socket right now (an address that could not be opened):
        // wait for the next timer, which moves to the next address.
        std::this_thread::sleep_for(wait);
        run_timers(Clock::now());
        return;
    }

    // Block until a datagram or the deadline, then read everything that is
    // already waiting without blocking again.
    std::size_t len = 0;
    auto r = socket_.recv(rx_, len, wait);
    while (r == net::UdpSocket::Recv::got) {
        handle_datagram(std::span(rx_.data(), len), Clock::now());
        if (!running_ || !socket_.is_open()) return;
        r = socket_.recv(rx_, len, std::chrono::milliseconds(0));
    }
    run_timers(Clock::now());
}

Clock::time_point Connection::next_deadline(Clock::time_point now) const {
    auto d = now + std::chrono::hours(1);
    if (hs_) {
        if (auto hd = hs_->deadline()) d = std::min(d, *hd);
    }
    if (retry_at_) d = std::min(d, *retry_at_);
    if (session_) {
        d = std::min(d, next_ping_);
        d = std::min(d, last_rx_ + silence_limit);
    }
    return d;
}

void Connection::run_timers(Clock::time_point now) {
    if (retry_at_ && now >= *retry_at_) {
        begin_handshake(now);
        return;
    }
    if (hs_) {
        hs_->on_timer(now);
        flush_handshake_output();
        if (hs_->state() == handshake::State::failed) handshake_failed(now);
        return;
    }
    if (!session_) return;
    if (now - last_rx_ >= silence_limit) {
        // Nothing for 10 s (no PONG, ROSTER or VOICE): the server is gone or
        // has forgotten us, for example after a restart (section 7.8).
        lose_connection(now, "no answer from the server for 10 s");
        return;
    }
    if (now >= next_ping_) send_ping(now);
}

void Connection::lose_connection(Clock::time_point now, const std::string& why) {
    session_.reset();
    roster_.clear();
    listener_.on_roster(roster_);
    set_status(Status::reconnecting, why + ", reconnecting");
    begin_handshake(now);
}

void Connection::handle_datagram(std::span<const std::uint8_t> pkt, Clock::time_point now) {
    if (pkt.empty() || pkt.size() > proto::max_datagram) return;   // longer: cut by recv, drop

    if (hs_) {
        hs_->on_datagram(pkt, now);
        if (hs_->state() == handshake::State::need_password_key) {
            // K_pw depends on the salt from CHALLENGE. Argon2id blocks this
            // thread for about half a second; never the UI thread.
            const auto& salt = hs_->salt();
            if (!kpw_cache_ || kpw_cache_->first != salt) {
                set_status(status_, "checking the password (this takes a moment)");
                auto kpw = auth::derive_password_key(opt_.password, salt);
                if (!kpw) {
                    hs_.reset();
                    set_status(Status::failed, "not enough memory for the password check");
                    socket_.close();
                    running_ = false;
                    return;
                }
                kpw_cache_.emplace(salt, *kpw);
                sodium_memzero(kpw->data(), kpw->size());
            }
            hs_->provide_password_key(kpw_cache_->second, Clock::now());
        }
        flush_handshake_output();
        if (hs_->state() == handshake::State::done) handshake_finished(now);
        else if (hs_->state() == handshake::State::failed) handshake_failed(now);
        return;
    }
    if (session_) handle_session_packet(pkt, now);
}

void Connection::handshake_finished(Clock::time_point now) {
    auto result = hs_->take_result();
    hs_.reset();
    session_ = std::move(result.session);
    welcome_ = result.welcome;
    seen_server_key_ = result.server_key;
    if (room_ >= welcome_.rooms) room_ = 0;

    bool enrolled = opt_.mode == proto::Mode::enroll;
    if (enrolled) {
        // From now on we are known by key: a reconnect is a login, and it
        // must reach the very server we just enrolled with.
        opt_.mode = proto::Mode::connect;
        opt_.pinned_server = result.server_key;
        wipe_password();
        if (kpw_cache_) sodium_memzero(kpw_cache_->second.data(), noise::key_len);
        kpw_cache_.reset();
    }
    ever_connected_ = true;
    try_again_count_ = 0;
    last_rx_ = now;   // the WELCOME
    last_rtt_.reset();
    set_status(Status::connected, "connected to " + socket_.peer_text());
    listener_.on_connected(welcome_, result.server_key, enrolled);
    // The first PING right away: it tells the server our room, and its PONG
    // gives the first round-trip time.
    send_ping(now);
}

void Connection::handshake_failed(Clock::time_point now) {
    failure_ = hs_->failure();
    reject_reason_ = hs_->reject_reason();
    if (hs_->server_key()) seen_server_key_ = hs_->server_key();
    hs_.reset();

    bool try_again = failure_ == handshake::Failure::rejected &&
                     reject_reason_ == static_cast<std::uint8_t>(proto::Reason::try_again);
    if (try_again && ++try_again_count_ <= max_try_again) {
        begin_handshake(now);
        return;
    }
    // After a lost connection, keep trying while the server is silent or
    // flaky. Every answer that is a decision (REJECT, changed identity) stops.
    bool transient = failure_ == handshake::Failure::timeout || failure_ == handshake::Failure::protocol_error;
    if (ever_connected_ && transient) {
        retry_at_ = now + retry_pause;
        set_status(Status::reconnecting, "the server does not answer, trying again");
        return;
    }

    std::string text = failure_ == handshake::Failure::rejected ? proto::reason_text(reject_reason_)
                                                                : handshake::failure_text(failure_);
    socket_.close();
    running_ = false;
    wipe_password();
    set_status(Status::failed, text);
}

void Connection::handle_session_packet(std::span<const std::uint8_t> pkt, Clock::time_point now) {
    // Section 6.6: length and type, then authenticate, only then trust type and id.
    proto::Header hdr{};
    std::size_t plain_len = 0;
    if (session_->open(pkt, hdr, plain_, plain_len) != session::OpenError::ok) return;
    last_rx_ = now;
    auto payload = std::span<const std::uint8_t>(plain_.data(), plain_len);

    switch (hdr.type) {
        case proto::Type::pong: {
            proto::Pong p{};
            if (hdr.id != 0 || proto::parse_pong(payload, p) != proto::Error::ok) return;
            for (auto& s : pings_) {
                if (!s.used && s.token == p.token) {
                    s.used = true;
                    last_rtt_ = std::chrono::duration_cast<std::chrono::microseconds>(now - s.at);
                    listener_.on_pong(p.token, *last_rtt_);
                    break;
                }
            }
            return;
        }
        case proto::Type::roster: {
            std::vector<proto::RosterEntry> r;
            if (hdr.id != 0 || proto::parse_roster(payload, r) != proto::Error::ok) return;
            roster_ = std::move(r);
            listener_.on_roster(roster_);
            return;
        }
        case proto::Type::voice: {
            proto::Voice v{};
            // id 0 is the server, never a speaker; our own id never comes back.
            if (hdr.id == 0 || hdr.id == welcome_.id || proto::parse_voice(payload, v) != proto::Error::ok) return;
            listener_.on_voice(hdr.id, v);
            return;
        }
        default:
            return;   // WELCOME again (a late repeat), or a type a server may not send
    }
}

bool Connection::send_session(proto::Type type, std::span<const std::uint8_t> payload) {
    if (!session_) return false;
    std::size_t n = session_->seal(type, welcome_.id, payload, tx_);
    if (n == 0) {
        if (session_->next_send_counter() == ~std::uint64_t{0}) {
            lose_connection(Clock::now(), "the session ran out of counters");
        }
        return false;
    }
    return socket_.send(std::span(tx_.data(), n));
}

std::optional<std::uint32_t> Connection::send_ping(Clock::time_point now) {
    if (!session_) return std::nullopt;
    std::uint32_t token = randombytes_random();
    std::array<std::uint8_t, proto::ping_len> payload;
    proto::write_ping(payload, proto::Ping{token, room_});
    next_ping_ = now + ping_every;
    if (!send_session(proto::Type::ping, payload)) return std::nullopt;
    pings_[ping_slot_] = SentPing{token, now, false};
    ping_slot_ = (ping_slot_ + 1) % pings_.size();
    return token;
}

std::optional<std::uint32_t> Connection::ping_now() { return send_ping(Clock::now()); }

void Connection::set_room(std::uint8_t room) {
    room_ = room;
    send_ping(Clock::now());
}

bool Connection::send_voice(std::uint16_t seq, std::uint8_t flags, std::span<const std::uint8_t> opus) {
    if (!session_) return false;
    std::array<std::uint8_t, proto::max_datagram> payload;
    std::size_t n = proto::write_voice(payload, proto::Voice{seq, flags, opus});
    if (n == 0) return false;
    return send_session(proto::Type::voice, std::span(payload.data(), n));
}

void Connection::stop() {
    // BYE lets the server drop us at once instead of after its 10 s timeout.
    // If it is lost, that timeout still does the job.
    if (session_) send_session(proto::Type::bye, {});
    session_.reset();
    hs_.reset();
    retry_at_.reset();
    socket_.close();
    socket_address_.reset();
    running_ = false;
    wipe_password();
    roster_.clear();
    if (status_ != Status::idle && status_ != Status::failed) set_status(Status::idle, "disconnected");
}

}   // namespace app
