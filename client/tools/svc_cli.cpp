// svc_cli: a headless simple-vc client for tests and debugging.
//
//   svc_cli --server HOST:PORT [--config-dir DIR] [--name NAME]
//           [--password-file FILE] [--seq-start N] [--null-audio | --audio] COMMAND...
//
// The commands run in order on one connection:
//
//   enroll      first time on this server: mode 1 with --name and the password
//   login       already enrolled: mode 0, checks the pinned server key
//   ping        PING now and wait up to 3 s for its PONG
//   roster      wait up to 6 s for a ROSTER and print it
//   room N      move to room N (sends a PING at once)
//   talk N      send N VOICE frames, one every 20 ms; the last one has END
//   listen S    print every VOICE frame that arrives in the next S seconds
//   mute        stop sending VOICE (one END if talking); PINGs go on
//   unmute
//   mic-check S needs --audio: for S seconds, once a second, what the
//               microphone delivers (no server needed, --server optional):
//               mic dc=... raw_rms_db=... rms_db=... peak=...
//               dc is a constant offset, raw_rms_db the level with it,
//               rms_db the level after the DC blocker (what the app's meter shows)
//   wait S      keep the connection alive for S seconds (PINGs go on)
//   bye         send BYE and close
//   forget      forget the pinned key of this server (after "identity changed")
//
// Output is one line per event, made to be read by scripts/e2e.sh:
//   ok enrolled id=1 max_bitrate=64000 max_clients=32 rooms=4
//   pong token=... rtt_us=...
//   roster id=1 room=0 name=alice
//   sent seq=7 flags=00 data=...
//   voice from=2 seq=7 flags=00 data=...
//   reject bad_password: The server password is wrong.
//   error identity_changed: ...
// Exit code: 0 when every command worked, 1 when one failed, 2 for bad usage.
//
// Without an audio option, VOICE carries made-up bytes instead of Opus, so
// the relay can be checked byte for byte.
//
// --null-audio runs the real audio path on miniaudio's null backend (no
// hardware): microphone, voice gate, Opus, jitter buffer, decoder, mixer.
// "talk N" then turns on a 400 Hz test tone as the microphone until N frames
// were sent, and turns it off; the voice gate closes after its 300 ms hold
// and sends END. "listen S" prints what the receiving side decoded:
//   audio-stats received=... decoded=... concealed=... late=... ends=...
//               order_errors=... rms_db=... freq_hz=...
// --audio does the same with the real default devices ("talk N" then just
// runs for N frames and the microphone decides), for checks by hand.

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <sodium.h>

#include "app/connection.hpp"
#include "app/files.hpp"
#include "audio/engine.hpp"
#include "proto/name.hpp"

namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

struct Args {
    std::string host;
    std::uint16_t port = 24682;
    std::filesystem::path config_dir;
    std::string name;
    std::optional<std::string> password_file;
    std::uint16_t seq_start = 0;
    std::optional<audio::Backend> audio;
    std::vector<std::string> commands;
};

int usage(const char* why) {
    std::fprintf(stderr,
                 "svc_cli: %s\n"
                 "usage: svc_cli --server HOST:PORT [--config-dir DIR] [--name NAME]\n"
                 "               [--password-file FILE] [--seq-start N] [--null-audio | --audio] COMMAND...\n"
                 "commands: enroll | login | ping | roster | room N | talk N | listen S | wait S |\n"
                 "          mute | unmute | bye | forget | mic-check S\n",
                 why);
    return 2;
}

template <typename T>
bool parse_number(const std::string& s, T& out) {
    auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
    return ec == std::errc() && p == s.data() + s.size();
}

// "host:port", "[v6addr]:port" or just "host".
bool parse_server(const std::string& s, std::string& host, std::uint16_t& port) {
    std::string port_text;
    if (!s.empty() && s[0] == '[') {
        auto end = s.find(']');
        if (end == std::string::npos) return false;
        host = s.substr(1, end - 1);
        if (end + 1 < s.size()) {
            if (s[end + 1] != ':') return false;
            port_text = s.substr(end + 2);
        }
    } else {
        auto colon = s.rfind(':');
        if (colon != std::string::npos && s.find(':') == colon) {
            host = s.substr(0, colon);
            port_text = s.substr(colon + 1);
        } else {
            host = s;   // a bare IPv6 address or a name without port
        }
    }
    return !host.empty() && (port_text.empty() || parse_number(port_text, port));
}

std::string hex(std::span<const std::uint8_t> b) { return app::to_hex(b); }

// The bytes that stand in for an Opus frame in phase 1: easy to recompute
// and different for every frame_seq.
std::vector<std::uint8_t> fake_opus(std::uint16_t seq) {
    std::vector<std::uint8_t> out(40);
    for (std::size_t i = 0; i < out.size(); i++) out[i] = static_cast<std::uint8_t>(seq * 7 + i);
    return out;
}

// Prints what the connection reports, and remembers what the commands wait for.
class Printer : public app::Listener {
public:
    explicit Printer(bool& listening) : listening_(listening) {}

    audio::Engine* engine = nullptr;   // set when audio runs

    void on_status(app::Status s, const std::string& text) override {
        std::printf("status %s: %s\n", app::status_name(s), text.c_str());
        std::fflush(stdout);
    }
    void on_connected(const proto::Welcome& w, const noise::Key& key, bool enrolled) override {
        connected_count++;
        last_enrolled = enrolled;
        server_key = key;
        if (engine) {
            engine->forget_speakers();   // ids are given out anew
            engine->set_max_bitrate(w.max_bitrate);
        }
        std::printf("ok %s id=%u max_bitrate=%u max_clients=%u rooms=%u\n", enrolled ? "enrolled" : "connected",
                    w.id, w.max_bitrate, w.max_clients, w.rooms);
        std::fflush(stdout);
    }
    void on_pong(std::uint32_t token, std::chrono::microseconds rtt) override {
        pongs.push_back(token);
        std::printf("pong token=%u rtt_us=%lld\n", token, static_cast<long long>(rtt.count()));
        std::fflush(stdout);
    }
    void on_roster(const std::vector<proto::RosterEntry>& r) override {
        if (r.empty()) return;   // cleared after a lost connection
        roster_count++;
        if (!print_rosters) return;
        print_rosters = false;
        for (const auto& e : r) std::printf("roster id=%u room=%u name=%s\n", e.id, e.room, e.name.c_str());
        std::fflush(stdout);
    }
    void on_voice(std::uint16_t speaker, const proto::Voice& v) override {
        if (engine) {
            engine->on_voice(speaker, v, Clock::now());
            return;
        }
        if (!listening_) return;
        std::printf("voice from=%u seq=%u flags=%02x data=%s\n", speaker, v.seq, v.flags, hex(v.opus).c_str());
        std::fflush(stdout);
    }

    int connected_count = 0;
    bool last_enrolled = false;
    noise::Key server_key{};
    std::vector<std::uint32_t> pongs;
    int roster_count = 0;
    bool print_rosters = false;

private:
    bool& listening_;
};

// Hands the engine's frames to the connection.
class ConnectionSink : public audio::VoiceSink {
public:
    explicit ConnectionSink(app::Connection& c) : conn_(c) {}
    bool send_voice(std::uint16_t seq, std::uint8_t flags, std::span<const std::uint8_t> opus) override {
        return conn_.send_voice(seq, flags, opus);
    }

private:
    app::Connection& conn_;
};

class Cli {
public:
    explicit Cli(Args args) : args_(std::move(args)), printer_(listening_), conn_(printer_), sink_(conn_) {}

    int run() {
        if (args_.config_dir.empty()) args_.config_dir = app::default_config_dir();
        if (args_.audio) {
            std::string err, warning;
            if (!engine_.start(*args_.audio, err, warning)) return fail("error audio:", err);
            if (!warning.empty()) std::fprintf(stderr, "warning: %s\n", warning.c_str());
            printer_.engine = &engine_;
        }
        server_id_ = app::server_id(args_.host, args_.port);
        std::string err;
        if (!servers_.load(args_.config_dir, err)) return fail("error", err);
        if (!err.empty()) std::fprintf(stderr, "warning: %s\n", err.c_str());

        auto& c = args_.commands;
        for (std::size_t i = 0; i < c.size(); i++) {
            const std::string& cmd = c[i];
            auto arg = [&](auto& out) {
                if (i + 1 >= c.size() || !parse_number(c[i + 1], out)) return false;
                i++;
                return true;
            };
            int rc = 0;
            if (cmd == "enroll") rc = connect(proto::Mode::enroll);
            else if (cmd == "login") rc = connect(proto::Mode::connect);
            else if (cmd == "ping") rc = ping();
            else if (cmd == "roster") rc = roster();
            else if (cmd == "bye") rc = bye();
            else if (cmd == "mic-check") {
                double secs = 0;
                if (!arg(secs) || secs <= 0) return usage("mic-check needs seconds");
                rc = mic_check(secs);
            } else if (cmd == "mute" || cmd == "unmute") {
                engine_.set_muted(cmd == "mute");
                std::printf("ok %s\n", cmd.c_str());
            }
            else if (cmd == "forget") rc = forget();
            else if (cmd == "room") {
                unsigned room = 0;
                if (!arg(room) || room > 255) return usage("room needs a number 0-255");
                rc = set_room(static_cast<std::uint8_t>(room));
            } else if (cmd == "talk") {
                int frames = 0;
                if (!arg(frames) || frames < 1) return usage("talk needs a frame count");
                rc = talk(frames);
            } else if (cmd == "listen" || cmd == "wait") {
                double secs = 0;
                if (!arg(secs) || secs < 0) return usage((cmd + " needs seconds").c_str());
                listening_ = cmd == "listen";
                rc = pump_for(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::duration<double>(secs)));
                listening_ = false;
                if (rc == 0 && cmd == "listen" && args_.audio) print_audio_stats();
            } else {
                return usage(("unknown command " + cmd).c_str());
            }
            if (rc != 0) {
                leave();
                return rc;
            }
        }
        leave();
        return 0;
    }

private:
    int fail(const char* kind, const std::string& text) {
        std::printf("%s %s\n", kind, text.c_str());
        std::fflush(stdout);
        return 1;
    }

    bool connected() const { return conn_.status() == app::Status::connected; }
    int need_connection() { return fail("error", "not connected (use enroll or login first)"); }

    int connect(proto::Mode mode) {
        app::ConnectOptions o;
        o.host = args_.host;
        o.port = args_.port;
        o.mode = mode;

        const app::KnownServer* known = servers_.find(server_id_);
        if (known) o.pinned_server = known->key;
        if (mode == proto::Mode::enroll) {
            o.name = args_.name;
            auto e = proto::check_name(o.name);
            if (e != proto::NameError::ok) {
                // Refused here, before any socket is opened.
                return fail("error bad_name:", std::string(proto::name_error_text(e)) + " Nothing was sent.");
            }
            if (!args_.password_file) return fail("error", "enroll needs --password-file");
            std::ifstream f(*args_.password_file);
            if (!f) return fail("error", "cannot read the password file");
            std::getline(f, o.password);
        } else if (!known) {
            // No pin means we never enrolled here; a login would trust any key.
            // A login without a pin is still allowed (the server answers
            // not_enrolled), but say so.
            std::fprintf(stderr, "warning: no pinned key for %s\n", server_id_.c_str());
        }

        std::string err;
        auto id = app::load_or_create_identity(args_.config_dir, err);
        if (!id) return fail("error", err);
        o.identity = *id;

        int before = printer_.connected_count;
        if (!conn_.start(std::move(o), err)) return fail("error", err);
        while (printer_.connected_count == before && conn_.status() != app::Status::failed) conn_.poll(1s);

        if (conn_.status() == app::Status::failed) {
            if (conn_.failure() == handshake::Failure::rejected) {
                return fail("reject", std::string(proto::reason_name(conn_.reject_reason())) + ": " +
                                          conn_.status_text());
            }
            if (conn_.failure() == handshake::Failure::identity_changed) {
                std::string got = conn_.seen_server_key() ? app::to_hex(*conn_.seen_server_key()) : "?";
                return fail("error identity_changed:", conn_.status_text() + " (server key now " + got + ")");
            }
            return fail("error", conn_.status_text());
        }

        if (printer_.last_enrolled) {
            // Pin only now: the server proof in WELCOME was checked.
            servers_.set(server_id_, app::KnownServer{printer_.server_key, args_.name});
            if (!servers_.save(args_.config_dir, err)) return fail("error", err);
        }
        return 0;
    }

    // Keeps the connection running until stop() says so or the time is up.
    template <typename Pred>
    bool pump_until(Clock::time_point end, Pred stop) {
        while (!stop()) {
            auto now = Clock::now();
            if (now >= end) return false;
            // Rounded up, never down: see Connection::poll.
            auto wait = std::chrono::ceil<std::chrono::milliseconds>(end - now);
            // With audio, the engine needs a turn every 10 or 20 ms.
            if (args_.audio) wait = std::min(wait, std::chrono::ceil<std::chrono::milliseconds>(next_tick_ - now));
            conn_.poll(std::max(wait, 0ms));
            if (args_.audio && Clock::now() >= next_tick_) {
                engine_.tick(connected() ? &sink_ : nullptr, Clock::now());
                next_tick_ = Clock::now() + engine_.tick_interval();
            }
        }
        return true;
    }

    void print_audio_stats() {
        auto st = engine_.stats();
        std::printf("audio-stats received=%llu decoded=%llu concealed=%llu late=%llu ends=%llu lost_ends=%llu "
                    "order_errors=%llu decode_errors=%llu rms_db=%.1f freq_hz=%.1f sent=%llu talks_ended=%llu\n",
                    static_cast<unsigned long long>(st.jitter.pushed), static_cast<unsigned long long>(st.decoded),
                    static_cast<unsigned long long>(st.jitter.concealed), static_cast<unsigned long long>(st.jitter.late),
                    static_cast<unsigned long long>(st.jitter.ends), static_cast<unsigned long long>(st.jitter.lost_ends),
                    static_cast<unsigned long long>(st.order_errors), static_cast<unsigned long long>(st.decode_errors),
                    st.decoded_rms_db, st.decoded_freq_hz, static_cast<unsigned long long>(st.frames_sent),
                    static_cast<unsigned long long>(st.talks_ended));
        std::fflush(stdout);
    }

    int pump_for(std::chrono::milliseconds d) {
        if (conn_.status() == app::Status::idle || conn_.status() == app::Status::failed) return need_connection();
        pump_until(Clock::now() + d, [] { return false; });
        return 0;
    }

    int ping() {
        if (!connected()) return need_connection();
        auto token = conn_.ping_now();
        if (!token) return fail("error", "could not send PING");
        bool got = pump_until(Clock::now() + 3s, [&] {
            return std::find(printer_.pongs.begin(), printer_.pongs.end(), *token) != printer_.pongs.end();
        });
        return got ? 0 : fail("error", "no PONG within 3 s");
    }

    int roster() {
        if (!connected()) return need_connection();
        int before = printer_.roster_count;
        printer_.print_rosters = true;
        bool got = pump_until(Clock::now() + 6s, [&] { return printer_.roster_count > before; });
        printer_.print_rosters = false;
        return got ? 0 : fail("error", "no ROSTER within 6 s");
    }

    int set_room(std::uint8_t room) {
        if (!connected()) return need_connection();
        if (room >= conn_.welcome().rooms) return fail("error", "the server has no room " + std::to_string(room));
        conn_.set_room(room);
        return 0;
    }

    int talk(int frames) {
        if (!connected()) return need_connection();
        if (args_.audio) return talk_audio(frames);
        auto next = Clock::now();
        for (int i = 0; i < frames; i++) {
            pump_until(next, [] { return false; });
            std::uint16_t seq = seq_++;
            std::uint8_t flags = i == frames - 1 ? proto::flag_end : 0;
            auto data = fake_opus(seq);
            if (!conn_.send_voice(seq, flags, data)) return fail("error", "could not send VOICE");
            std::printf("sent seq=%u flags=%02x data=%s\n", seq, flags, hex(data).c_str());
            next += 20ms;
        }
        std::fflush(stdout);
        return 0;
    }

    // The real audio path: the test tone (null backend) or the real
    // microphone (--audio) goes through the voice gate and Opus.
    int talk_audio(int frames) {
        auto before = engine_.stats();
        if (*args_.audio == audio::Backend::null_test) {
            engine_.set_test_tone(true);
            bool ok = pump_until(Clock::now() + std::chrono::milliseconds(20 * frames + 2000), [&] {
                return engine_.stats().frames_sent >= before.frames_sent + static_cast<std::uint64_t>(frames);
            });
            engine_.set_test_tone(false);
            if (!ok) return fail("error", "the test tone did not open the voice gate");
            // The gate holds for 300 ms, then sends END.
            pump_until(Clock::now() + 2s, [&] { return !engine_.talking(); });
        } else {
            pump_until(Clock::now() + std::chrono::milliseconds(20 * frames), [] { return false; });
        }
        auto after = engine_.stats();
        std::printf("sent-audio frames=%llu ends=%llu\n",
                    static_cast<unsigned long long>(after.frames_sent - before.frames_sent),
                    static_cast<unsigned long long>(after.talks_ended - before.talks_ended));
        std::fflush(stdout);
        return 0;
    }

    // END before BYE, if a talk is still going on.
    void leave() {
        if (args_.audio && connected()) engine_.finish_talk(&sink_);
        conn_.stop();
    }

    int mic_check(double secs) {
        if (!args_.audio) return fail("error", "mic-check needs --audio");
        engine_.take_input_check();   // start fresh
        auto end = Clock::now() + std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(secs));
        while (Clock::now() < end) {
            pump_until(std::min(end, Clock::now() + 1s), [] { return false; });
            auto c = engine_.take_input_check();
            if (c.frames == 0) {
                std::printf("mic no samples (is there a microphone?)\n");
            } else {
                std::printf("mic dc=%+.4f raw_rms_db=%.1f rms_db=%.1f peak=%.3f\n", c.dc, c.raw_rms_db, c.rms_db,
                            c.peak);
            }
            std::fflush(stdout);
        }
        return 0;
    }

    int bye() {
        bool was = connected();
        leave();
        std::printf("ok bye\n");
        return was ? 0 : need_connection();
    }

    int forget() {
        servers_.forget(server_id_);
        std::string err;
        if (!servers_.save(args_.config_dir, err)) return fail("error", err);
        std::printf("ok forgot %s\n", server_id_.c_str());
        return 0;
    }

    Args args_;
    bool listening_ = false;
    Printer printer_;
    app::Connection conn_;
    ConnectionSink sink_;
    audio::Engine engine_;   // only started with --null-audio or --audio
    Clock::time_point next_tick_{};
    app::ServerList servers_;
    std::string server_id_;
    std::uint16_t seq_ = args_.seq_start;
};

}   // namespace

int main(int argc, char** argv) {
    if (sodium_init() < 0) {
        std::fprintf(stderr, "svc_cli: libsodium cannot start\n");
        return 1;
    }
    Args a;
    std::string server;
    for (int i = 1; i < argc; i++) {
        std::string s = argv[i];
        auto value = [&]() -> std::optional<std::string> {
            if (i + 1 >= argc) return std::nullopt;
            return std::string(argv[++i]);
        };
        if (s == "--server") {
            auto v = value();
            if (!v) return usage("--server needs HOST:PORT");
            server = *v;
        } else if (s == "--config-dir") {
            auto v = value();
            if (!v) return usage("--config-dir needs a directory");
            a.config_dir = *v;
        } else if (s == "--name") {
            auto v = value();
            if (!v) return usage("--name needs a name");
            a.name = *v;
        } else if (s == "--password-file") {
            a.password_file = value();
            if (!a.password_file) return usage("--password-file needs a file");
        } else if (s == "--seq-start") {
            auto v = value();
            if (!v || !parse_number(*v, a.seq_start)) return usage("--seq-start needs a number 0-65535");
        } else if (s == "--null-audio") {
            a.audio = audio::Backend::null_test;
        } else if (s == "--audio") {
            a.audio = audio::Backend::system;
        } else if (s.starts_with("--")) {
            return usage(("unknown option " + s).c_str());
        } else {
            a.commands.push_back(s);
        }
    }
    bool only_mic_check = a.commands.size() == 2 && a.commands[0] == "mic-check";
    if (server.empty() && !only_mic_check) return usage("--server is required");
    if (!server.empty() && !parse_server(server, a.host, a.port)) return usage("bad --server");
    if (a.commands.empty()) return usage("no commands");
    return Cli(std::move(a)).run();
}
