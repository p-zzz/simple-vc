#include "app/client.hpp"

#include <algorithm>

#include "proto/handshake.hpp"

namespace app {

Client::Client(std::filesystem::path config_dir, audio::Backend backend, std::function<void()> wake_ui)
    : dir_(std::move(config_dir)), backend_(backend), wake_ui_(std::move(wake_ui)), conn_(*this) {
    sink_.conn = &conn_;
    std::string warning;
    settings_ = Settings::load(dir_, warning);
    servers_.load(dir_, warning);
    file_warning_ = warning;
    engine_.set_threshold_db(settings_.threshold_db);
    thread_ = std::thread([this] { run(); });
}

Client::~Client() {
    wake_enabled_.store(false);   // the UI loop has ended: do not post to it any more
    {
        std::lock_guard lock(queue_mutex_);
        quit_ = true;
    }
    queue_cv_.notify_one();
    thread_.join();
}

// ---- commands -------------------------------------------------------------------

void Client::post(std::function<void()> command) {
    {
        std::lock_guard lock(queue_mutex_);
        queue_.push_back(std::move(command));
    }
    queue_cv_.notify_one();
}

void Client::connect(ConnectRequest request) {
    post([this, r = std::move(request)]() mutable {
        do_connect(r);
        // The password lived in this copy only; wipe it (Connection keeps its own).
        std::fill(r.password.begin(), r.password.end(), '\0');
    });
}

void Client::disconnect() {
    post([this] { do_disconnect(); });
}

void Client::move_to_room(std::uint8_t room) {
    post([this, room] {
        if (conn_.status() != Status::connected || room >= state_.rooms) return;
        conn_.set_room(room);   // sends a PING at once
        state_.room = room;
        publish();
    });
}

void Client::set_self_muted(bool muted) {
    engine_.set_muted(muted);   // atomic: the engine sends one END if we were talking
    post([this, muted] {
        state_.self_muted = muted;
        publish();
    });
}

void Client::forget_server(const std::string& host, std::uint16_t port) {
    post([this, id = server_id(host, port)] {
        std::string err;
        {
            std::lock_guard lock(mutex_);
            servers_.forget(id);
            if (!servers_.save(dir_, err)) file_warning_ = err;
        }
        if (state_.server == id) {
            state_.pinned = false;
            state_.enrolled_name.clear();
            state_.problem = Problem::none;
            state_.status_text = "The old key is forgotten. Connect with the password to enroll again.";
        }
        publish();
    });
}

void Client::set_threshold_db(float db) {
    engine_.set_threshold_db(db);
    std::lock_guard lock(mutex_);
    settings_.threshold_db = db;
}

void Client::set_volume(const std::string& name, Volume v, bool save) {
    {
        std::lock_guard lock(mutex_);
        settings_.volumes[name] = v;
    }
    post([this, save] {
        apply_volumes();
        if (save) save_settings();
    });
}

void Client::save() {
    post([this] { save_settings(); });
}

// ---- what the UI reads ------------------------------------------------------------

Snapshot Client::snapshot() const {
    std::lock_guard lock(mutex_);
    return snapshot_;
}

Settings Client::settings() const {
    std::lock_guard lock(mutex_);
    return settings_;
}

std::optional<KnownServer> Client::known_server(const std::string& host, std::uint16_t port) const {
    std::lock_guard lock(mutex_);
    const KnownServer* k = servers_.find(server_id(host, port));
    if (!k) return std::nullopt;
    return *k;
}

std::string Client::file_warning() const {
    std::lock_guard lock(mutex_);
    return file_warning_;
}

// ---- the network thread -------------------------------------------------------------

void Client::run() {
    for (;;) {
        std::deque<std::function<void()>> commands;
        {
            std::unique_lock lock(queue_mutex_);
            bool active = conn_.status() == Status::connecting || conn_.status() == Status::connected ||
                          conn_.status() == Status::reconnecting;
            // Not connected: sleep until the UI asks for something. No timer, no CPU.
            if (!active) queue_cv_.wait(lock, [this] { return quit_ || !queue_.empty(); });
            if (quit_) break;
            commands.swap(queue_);
        }
        for (auto& c : commands) c();

        bool active = conn_.status() == Status::connecting || conn_.status() == Status::connected ||
                      conn_.status() == Status::reconnecting;
        if (!active) continue;

        // Connected (or getting there): the socket and the audio tick decide
        // when to wake. Commands wait at most one tick (10-20 ms).
        auto now = Clock::now();
        auto wait = std::chrono::ceil<std::chrono::milliseconds>(next_tick_ - now);
        conn_.poll(std::clamp(wait, std::chrono::milliseconds(0), audio::tick_interval_quiet));
        now = Clock::now();
        if (now >= next_tick_) {
            engine_.tick(conn_.status() == Status::connected ? &sink_ : nullptr, now);
            next_tick_ = now + engine_.tick_interval();
            update_speaking(now);
        }
    }
    do_disconnect();
    save_settings();
}

void Client::do_connect(const ConnectRequest& r) {
    do_disconnect();

    std::string id = server_id(r.host, r.port);
    std::optional<KnownServer> known;
    {
        std::lock_guard lock(mutex_);
        if (const KnownServer* k = servers_.find(id)) known = *k;
        // Remember the fields for next time (never the password).
        settings_.host = r.host;
        settings_.port = r.port;
        if (!r.name.empty()) settings_.name = r.name;
    }
    save_settings();

    state_ = Snapshot{};
    state_.server = id;
    state_.pinned = known.has_value();
    state_.enrolled_name = known ? known->name : "";
    state_.self_muted = engine_.muted();
    server_host_ = r.host;
    server_port_ = r.port;

    ConnectOptions o;
    o.host = r.host;
    o.port = r.port;
    if (known) o.pinned_server = known->key;
    if (!known || r.enroll) {
        // First time on this server (or it forgot us): enroll with name and password.
        o.mode = proto::Mode::enroll;
        o.name = r.name;
        o.password = r.password;
        enroll_name_ = r.name;
    } else {
        o.mode = proto::Mode::connect;   // known by key: no password needed
    }

    std::string err;
    auto identity = load_or_create_identity(dir_, err);
    if (!identity) {
        state_.status = Status::failed;
        state_.status_text = "Cannot use the identity file: " + err;
        state_.problem = Problem::other;
        publish();
        return;
    }
    o.identity = *identity;

    // Audio runs only while connected: an idle app holds no devices.
    std::string warning;
    if (!engine_.running() && !engine_.start(backend_, err, warning)) {
        warning = "Audio does not work: " + err + ". You stay connected but cannot hear or talk.";
    }
    state_.audio_warning = warning;
    next_tick_ = Clock::now();

    if (!conn_.start(std::move(o), err)) {
        // A bad name or a host that does not resolve: nothing was sent.
        state_.status = Status::failed;
        state_.status_text = err;
        state_.problem = Problem::other;
        engine_.stop();
        publish();
        return;
    }
    std::fill(o.password.begin(), o.password.end(), '\0');
    publish();
}

void Client::do_disconnect() {
    if (conn_.status() == Status::connected) engine_.finish_talk(&sink_);   // END before BYE
    conn_.stop();
    engine_.stop();
    engine_.forget_speakers();
    last_voice_.clear();
    state_.roster.clear();
    state_.speaking.clear();
    state_.rtt.reset();
    publish();
}

void Client::after_failure() {
    state_.roster.clear();
    state_.speaking.clear();
    if (conn_.failure() == handshake::Failure::identity_changed) {
        state_.problem = Problem::identity_changed;
    } else if (conn_.failure() == handshake::Failure::rejected &&
               conn_.reject_reason() == static_cast<std::uint8_t>(proto::Reason::not_enrolled)) {
        state_.problem = Problem::not_enrolled;
    } else {
        state_.problem = Problem::other;
    }
    engine_.stop();
}

// ---- Listener -------------------------------------------------------------------------

void Client::on_status(Status s, const std::string& text) {
    state_.status = s;
    state_.status_text = text;
    if (s == Status::failed) after_failure();
    if (s == Status::connected) state_.problem = Problem::none;
    if (s == Status::reconnecting) {
        // A new session gives new ids: who is speaking is unknown again.
        last_voice_.clear();
        state_.speaking.clear();
        state_.rtt.reset();
    }
    publish();
}

void Client::on_connected(const proto::Welcome& w, const noise::Key& server_key, bool enrolled) {
    engine_.forget_speakers();   // ids are given out anew
    engine_.set_max_bitrate(w.max_bitrate);
    last_voice_.clear();
    state_.my_id = w.id;
    state_.rooms = w.rooms;
    state_.room = conn_.room();
    if (enrolled) {
        // The server proved it knows the password: only now pin its key.
        std::lock_guard lock(mutex_);
        servers_.set(state_.server, KnownServer{server_key, enroll_name_});
        std::string err;
        if (!servers_.save(dir_, err)) file_warning_ = "Could not save the server's key: " + err;
        state_.pinned = true;
        state_.enrolled_name = enroll_name_;
    }
    apply_volumes();
    publish();
}

void Client::on_pong(std::uint32_t, std::chrono::microseconds rtt) {
    state_.rtt = rtt;
    publish();
}

void Client::on_roster(const std::vector<proto::RosterEntry>& roster) {
    state_.roster = roster;
    for (const auto& e : roster) {
        if (e.id == state_.my_id) state_.room = e.room;   // the server's view of where we are
    }
    // Saved volumes follow names, so set them for whatever ids those names have now.
    apply_volumes();
    publish();
}

void Client::on_voice(std::uint16_t speaker, const proto::Voice& v) {
    auto now = Clock::now();
    engine_.on_voice(speaker, v, now);
    if (!(v.flags & proto::flag_end)) last_voice_[speaker] = now;
}

void Client::update_speaking(Clock::time_point now) {
    std::set<std::uint16_t> speaking;
    for (auto it = last_voice_.begin(); it != last_voice_.end();) {
        if (now - it->second < speaking_window) {
            speaking.insert(it->first);
            ++it;
        } else {
            it = last_voice_.erase(it);
        }
    }
    // Wake the UI only when the set changes, not for every frame.
    if (speaking != state_.speaking) {
        state_.speaking = std::move(speaking);
        publish();
    }
}

void Client::apply_volumes() {
    std::lock_guard lock(mutex_);
    for (const auto& e : state_.roster) {
        auto it = settings_.volumes.find(e.name);
        if (it == settings_.volumes.end()) engine_.set_speaker_volume(e.id, 0.0f, false);
        else engine_.set_speaker_volume(e.id, it->second.db, it->second.muted);
    }
}

void Client::save_settings() {
    std::lock_guard lock(mutex_);
    std::string err;
    if (!settings_.save(dir_, err)) file_warning_ = "Could not save the settings: " + err;
}

void Client::publish() {
    state_.version++;
    {
        std::lock_guard lock(mutex_);
        snapshot_ = state_;
    }
    if (wake_ui_ && wake_enabled_.load()) wake_ui_();
}

}   // namespace app
