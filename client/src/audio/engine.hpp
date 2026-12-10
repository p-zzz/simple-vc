#pragma once
// The audio side of the client: microphone -> voice gate -> Opus -> VOICE,
// and VOICE -> jitter buffer -> Opus -> mix -> speakers.
//
// Threads:
//
//   capture callback   (miniaudio's thread) copies microphone samples into
//                      capture_ring_. Nothing else.
//   playback callback  (miniaudio's thread) reads each speaker's ring, applies
//                      the per-person gain, sums and soft-limits. Nothing else.
//   network thread     everything else, in tick() and on_voice(): level
//                      meter, voice gate, encoding, jitter buffers, decoding.
//
// The callbacks never allocate, lock, log or touch the network (brief 3.3).
// They share only lock-free rings and atomics with the network thread.
//
// The network thread calls tick() every 10 ms while someone is heard (20 ms
// otherwise, to wake up less when idle). Each
// tick encodes all complete 20 ms frames the microphone produced, and tops
// up every speaker's ring to about 30 ms by pulling frames from its jitter
// buffer. The playback callback empties those rings at the sound card's own
// pace, so the sound card clock decides how fast the jitter buffers play.

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <unordered_map>

#include "audio/jitter.hpp"
#include "audio/opus_codec.hpp"
#include "audio/ring.hpp"
#include "audio/vad.hpp"
#include "proto/proto.hpp"

namespace audio {

using Clock = std::chrono::steady_clock;

// How often tick() should run: every 10 ms while someone is heard (the
// speaker rings must stay topped up), every 20 ms otherwise (only the
// microphone needs it, one frame per 20 ms). See Engine::tick_interval().
inline constexpr auto tick_interval_playing = std::chrono::milliseconds(10);
inline constexpr auto tick_interval_quiet   = std::chrono::milliseconds(20);
inline constexpr std::size_t max_speakers = 32;   // the server's largest roster

enum class Backend {
    system,     // the default input and output devices
    null_test,  // miniaudio's null backend: no hardware, for tests. The
                // "microphone" plays a test tone while set_test_tone(true).
};

// Where encoded frames go (the connection). Called on the network thread.
class VoiceSink {
public:
    virtual ~VoiceSink() = default;
    virtual bool send_voice(std::uint16_t seq, std::uint8_t flags, std::span<const std::uint8_t> opus) = 0;
};

struct Stats {
    // sending
    std::uint64_t frames_captured = 0;   // 20 ms frames analysed
    std::uint64_t frames_sent = 0;       // VOICE packets with audio
    std::uint64_t talks_ended = 0;       // END frames sent
    std::uint64_t capture_overflows = 0; // samples lost because tick() was late
    // receiving, summed over all speakers
    JitterBuffer::Stats jitter;
    std::uint64_t decoded = 0;           // frames decoded from real data
    std::uint64_t decode_errors = 0;
    std::uint64_t order_errors = 0;      // played frames not in frame_seq order (must stay 0)
    std::uint64_t playback_underruns = 0;
    // the decoded sound itself (frames above -50 dBFS, no concealment): to check a test tone
    double decoded_rms_db = -100;
    double decoded_freq_hz = 0;          // from zero crossings
};

class Engine {
public:
    Engine();
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    // Opens the devices and starts the callbacks. If only one of input and
    // output can be opened, audio runs with that one and warning says so.
    bool start(Backend backend, std::string& error, std::string& warning);
    void stop();
    bool running() const { return running_; }

    // ---- network thread --------------------------------------------------
    // From WELCOME: our bitrate is 32 kbit/s, never above the server's limit.
    void set_max_bitrate(std::uint32_t bps);
    void on_voice(std::uint16_t speaker, const proto::Voice& v, Clock::time_point now);
    // sink is null while not connected: then nothing is sent and the
    // microphone is only measured.
    void tick(VoiceSink* sink, Clock::time_point now);
    // Before leaving (BYE) or dropping the connection: if we are talking,
    // send the END now, so listeners stop at once instead of concealing.
    void finish_talk(VoiceSink* sink);
    // After a disconnect or reconnect: ids are given out again, forget them all.
    void forget_speakers();

    // The microphone before and after the DC blocker, since the last call
    // (for svc_cli's mic-check). Network thread.
    struct InputCheck {
        std::uint64_t frames = 0;
        double dc = 0;           // mean of the raw samples: the offset
        double raw_rms_db = -100;
        double rms_db = -100;    // after the DC blocker: what the meter shows
        double peak = 0;         // largest raw sample, 1.0 = full scale
    };
    InputCheck take_input_check();
    // When the next tick() is due, as a wait from now.
    std::chrono::milliseconds tick_interval() const;
    Stats stats() const;

    // ---- any thread -------------------------------------------------------
    void set_muted(bool muted) { muted_.store(muted); }
    bool muted() const { return muted_.load(); }
    void set_threshold_db(float db) { threshold_db_.store(db); }
    float threshold_db() const { return threshold_db_.load(); }
    // Level of the last microphone frame, for the meter.
    float input_level_db() const { return input_level_db_.load(); }
    bool talking() const { return talking_.load(); }
    // Per-person volume, -30 to +12 dB, or muted. Kept per id until forget_speakers().
    void set_speaker_volume(std::uint16_t id, float db, bool muted);
    void set_test_tone(bool on) { test_tone_.store(on); }

    // Called by miniaudio (public only so the C callbacks can reach them).
    void on_capture(const float* in, std::size_t n);
    void on_playback(float* out, std::size_t n);

private:
    // Shared with the playback callback: only atomics and the ring.
    struct Output {
        FloatRing ring{4096};                 // about 85 ms
        std::atomic<float> gain{1.0f};
        std::atomic<bool> active{false};
    };
    // Network thread only.
    struct Speaker {
        bool in_use = false;
        std::uint16_t id = 0;
        JitterBuffer jitter;
        Decoder decoder;
        Clock::time_point last_voice{};
        bool have_last_seq = false;
        std::uint16_t last_played_seq = 0;
    };

    void send_frames(VoiceSink* sink);
    void fill_outputs(Clock::time_point now);
    Speaker* speaker_for(std::uint16_t id, Clock::time_point now);
    void apply_gains();
    void analyse_decoded(std::span<const float> pcm);

    struct Devices;                           // miniaudio objects (they must not move)
    std::unique_ptr<Devices> dev_;
    bool running_ = false;

    // capture
    FloatRing capture_ring_{65536};           // over 1 s: survives a slow tick
    std::atomic<std::uint64_t> capture_overflows_{0};
    std::atomic<bool> test_tone_{false};
    std::array<float, 120> tone_{};           // one period of 400 Hz at 48 kHz
    std::size_t tone_pos_ = 0;                // capture callback only

    // sending (network thread)
    Encoder encoder_;
    VoiceGate gate_;
    DcBlocker dc_blocker_;
    std::uint16_t seq_ = 0;
    std::atomic<bool> talking_{false};
    std::atomic<bool> muted_{false};
    std::atomic<float> threshold_db_{VoiceGate::default_threshold_db};
    std::atomic<float> input_level_db_{-100.0f};
    std::array<float, frame_samples> frame_{};
    std::array<std::uint8_t, max_opus_bytes> packet_{};

    // receiving
    std::array<Output, max_speakers> outputs_;
    // On the heap: 32 jitter buffers are about 600 KB, too much for a stack
    // (Windows gives a thread 1 MB), and an Engine may well be a local variable.
    std::unique_ptr<std::array<Speaker, max_speakers>> speakers_ = std::make_unique<std::array<Speaker, max_speakers>>();
    std::array<float, frame_samples> pcm_{};
    std::atomic<std::uint64_t> underruns_{0};
    std::array<float, 1024> mix_scratch_{};   // playback callback only

    // per-person volume, set from any thread
    std::mutex volume_mutex_;
    std::unordered_map<std::uint16_t, float> volume_;   // id -> linear gain (0: muted)
    std::atomic<bool> volume_dirty_{false};

    // statistics (network thread)
    Stats stats_;
    double check_sum_ = 0, check_sq_ = 0, check_sq_filtered_ = 0, check_peak_ = 0;
    std::uint64_t check_samples_ = 0, check_frames_ = 0;
    JitterBuffer::Stats retired_jitter_;      // from speakers that left
    double decoded_energy_ = 0;
    std::uint64_t decoded_samples_ = 0;
    std::uint64_t zero_crossings_ = 0;
    float last_sample_ = 0;
};

}   // namespace audio
