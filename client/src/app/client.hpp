#pragma once
// Everything the app does besides drawing: one network thread that owns the
// connection and the audio engine, the identity, the pinned server keys and
// the settings.
//
// The UI thread talks to it only through this class:
//   - commands (connect, disconnect, move to a room, ...) are queued and run
//     on the network thread;
//   - what the UI shows comes from snapshot(), a copy made under a mutex;
//   - when something visible changes, the network thread calls wake_ui (the
//     app passes glfwPostEmptyEvent), so the UI can sleep in between.
// The meter level and the talking flag are atomics in the engine and can be
// read at any time.
//
// When not connected, the network thread sleeps on a condition variable and
// the audio devices are closed. While connected it wakes every 10-20 ms for
// the audio engine (see audio::Engine::tick_interval).

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "app/connection.hpp"
#include "app/files.hpp"
#include "app/settings.hpp"
#include "audio/engine.hpp"

namespace app {

// A VOICE frame in the last 300 ms marks someone as speaking (brief 3.2).
inline constexpr auto speaking_window = std::chrono::milliseconds(300);

// Problems the UI offers a way out of.
enum class Problem {
    none,
    identity_changed,   // the server's key is not the pinned one: offer "forget"
    not_enrolled,       // the server does not know us (any more): offer enrolling again
    other,              // see Snapshot::status_text
};

struct Snapshot {
    std::uint64_t version = 0;   // goes up with every change, so the UI can tell
    Status status = Status::idle;
    std::string status_text;
    Problem problem = Problem::none;
    std::optional<std::chrono::microseconds> rtt;

    // The server the connection is for, and what we know about it.
    std::string server;           // "host:port"
    bool pinned = false;          // we enrolled there before
    std::string enrolled_name;    // the name we enrolled with

    // In the call.
    std::uint16_t my_id = 0;
    std::uint8_t rooms = 0;
    std::uint8_t room = 0;
    std::vector<proto::RosterEntry> roster;
    std::set<std::uint16_t> speaking;   // ids heard in the last 300 ms
    bool self_muted = false;
    std::string audio_warning;          // "no microphone", ...
};

struct ConnectRequest {
    std::string host;
    std::uint16_t port = 24682;
    std::string name;       // only used when enrolling
    std::string password;   // only used when enrolling; never stored
    bool enroll = false;    // enroll although a key is pinned (after not_enrolled)
};

class Client : private Listener {
public:
    // config_dir: where identity, servers and settings live.
    Client(std::filesystem::path config_dir, audio::Backend backend, std::function<void()> wake_ui);
    ~Client();
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    // ---- commands (any thread; they run on the network thread) ----------------
    void connect(ConnectRequest request);
    void disconnect();
    void move_to_room(std::uint8_t room);
    void set_self_muted(bool muted);
    // Forget the pinned key of host:port (after "the server's identity has changed").
    void forget_server(const std::string& host, std::uint16_t port);
    // Takes effect at once; saved by save() (call it when the slider is let go).
    void set_threshold_db(float db);
    void save();
    // Per-person volume by display name; applied at once, and saved to the
    // settings file when save is true (not on every step of a slider drag).
    void set_volume(const std::string& name, Volume v, bool save);

    // ---- what the UI reads ---------------------------------------------------------
    Snapshot snapshot() const;
    // The settings as last saved (for the connect screen and the sliders).
    Settings settings() const;
    // Is a key pinned for host:port? (The connect screen asks while typing.)
    std::optional<KnownServer> known_server(const std::string& host, std::uint16_t port) const;
    float input_level_db() const { return engine_.input_level_db(); }
    bool talking() const { return engine_.talking(); }
    // Settings and servers files that could not be written or read.
    std::string file_warning() const;

private:
    // Listener (called on the network thread, inside Connection::poll).
    void on_status(Status s, const std::string& text) override;
    void on_connected(const proto::Welcome& w, const noise::Key& server_key, bool enrolled) override;
    void on_pong(std::uint32_t token, std::chrono::microseconds rtt) override;
    void on_roster(const std::vector<proto::RosterEntry>& roster) override;
    void on_voice(std::uint16_t speaker, const proto::Voice& v) override;

    // Network thread.
    void run();
    void post(std::function<void()> command);
    void do_connect(const ConnectRequest& r);
    void do_disconnect();
    void after_failure();
    void update_speaking(Clock::time_point now);
    void apply_volumes();
    void publish();   // copy the state into the snapshot, wake the UI
    void save_settings();

    // A sink for the engine: our connection.
    struct Sink : audio::VoiceSink {
        Connection* conn = nullptr;
        bool send_voice(std::uint16_t seq, std::uint8_t flags, std::span<const std::uint8_t> opus) override {
            return conn->send_voice(seq, flags, opus);
        }
    };

    const std::filesystem::path dir_;
    const audio::Backend backend_;
    const std::function<void()> wake_ui_;

    // Commands from the UI.
    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::deque<std::function<void()>> queue_;
    bool quit_ = false;
    // Cleared when the app shuts down: after that nobody processes UI wake-ups.
    std::atomic<bool> wake_enabled_{true};

    // Network thread only.
    Connection conn_;
    audio::Engine engine_;
    Sink sink_;
    Snapshot state_;   // the next snapshot, built here
    std::string server_host_;
    std::uint16_t server_port_ = 0;
    std::string enroll_name_;
    std::map<std::uint16_t, Clock::time_point> last_voice_;
    Clock::time_point next_tick_{};

    // Shared with the UI thread, under mutex_.
    mutable std::mutex mutex_;
    Snapshot snapshot_;
    Settings settings_;
    ServerList servers_;
    std::string file_warning_;

    std::thread thread_;   // last: started when everything above exists
};

}   // namespace app
