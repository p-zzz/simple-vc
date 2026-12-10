#include "audio/engine.hpp"

#include <algorithm>
#include <cmath>
#include <numbers>

#include "audio/mixer.hpp"
#include "audio/miniaudio_config.hpp"

namespace audio {

namespace {

// Keep each speaker's ring above 30 ms after a tick: the next tick comes
// 10 ms later, the playback callback takes 10 ms at a time, so it never runs dry.
constexpr std::size_t low_water = frame_samples + frame_samples / 2;

// A speaker slot is given back after this long without VOICE.
constexpr auto speaker_idle = std::chrono::seconds(2);

void capture_callback(ma_device* device, void* /*out*/, const void* in, ma_uint32 frames) {
    static_cast<Engine*>(device->pUserData)->on_capture(static_cast<const float*>(in), frames);
}

void playback_callback(ma_device* device, void* out, const void* /*in*/, ma_uint32 frames) {
    static_cast<Engine*>(device->pUserData)->on_playback(static_cast<float*>(out), frames);
}

void add(JitterBuffer::Stats& a, const JitterBuffer::Stats& b) {
    a.pushed += b.pushed;
    a.played += b.played;
    a.concealed += b.concealed;
    a.late += b.late;
    a.stale += b.stale;
    a.skipped += b.skipped;
    a.talks += b.talks;
    a.ends += b.ends;
    a.lost_ends += b.lost_ends;
}

}   // namespace

struct Engine::Devices {
    ma_context context{};
    ma_device capture{};
    ma_device playback{};
    bool context_ok = false;
    bool capture_ok = false;
    bool playback_ok = false;
};

static_assert(std::atomic<float>::is_always_lock_free, "the callbacks need lock-free atomics");
static_assert(std::atomic<std::uint64_t>::is_always_lock_free, "the callbacks need lock-free atomics");

Engine::Engine() {
    for (std::size_t i = 0; i < tone_.size(); i++) {
        tone_[i] = 0.3f * static_cast<float>(std::sin(2.0 * std::numbers::pi * static_cast<double>(i) /
                                                      static_cast<double>(tone_.size())));
    }
}

Engine::~Engine() { stop(); }

bool Engine::start(Backend backend, std::string& error, std::string& warning) {
    stop();
    if (!encoder_.ok()) {
        error = "cannot create the Opus encoder";
        return false;
    }
    dev_ = std::make_unique<Devices>();
    dc_blocker_.reset();

    ma_backend null_backend[] = {ma_backend_null};
    ma_context_config ctx_cfg = ma_context_config_init();
    ma_result r = backend == Backend::null_test ? ma_context_init(null_backend, 1, &ctx_cfg, &dev_->context)
                                                : ma_context_init(nullptr, 0, &ctx_cfg, &dev_->context);
    if (r != MA_SUCCESS) {
        error = std::string("cannot start audio: ") + ma_result_description(r);
        dev_.reset();
        return false;
    }
    dev_->context_ok = true;

    // We ask for 48 kHz mono float; miniaudio converts from whatever the
    // device really uses. The default devices: no device choice in v1.
    ma_device_config cap = ma_device_config_init(ma_device_type_capture);
    cap.capture.format = ma_format_f32;
    cap.capture.channels = 1;
    cap.sampleRate = sample_rate;
    cap.periodSizeInMilliseconds = 10;
    cap.performanceProfile = ma_performance_profile_low_latency;
    cap.dataCallback = capture_callback;
    cap.pUserData = this;

    ma_device_config play = ma_device_config_init(ma_device_type_playback);
    play.playback.format = ma_format_f32;
    play.playback.channels = 1;
    play.sampleRate = sample_rate;
    play.periodSizeInMilliseconds = 10;
    play.performanceProfile = ma_performance_profile_low_latency;
    play.dataCallback = playback_callback;
    play.pUserData = this;

    dev_->capture_ok = ma_device_init(&dev_->context, &cap, &dev_->capture) == MA_SUCCESS;
    if (dev_->capture_ok && ma_device_start(&dev_->capture) != MA_SUCCESS) {
        ma_device_uninit(&dev_->capture);
        dev_->capture_ok = false;
    }
    dev_->playback_ok = ma_device_init(&dev_->context, &play, &dev_->playback) == MA_SUCCESS;
    if (dev_->playback_ok && ma_device_start(&dev_->playback) != MA_SUCCESS) {
        ma_device_uninit(&dev_->playback);
        dev_->playback_ok = false;
    }

    if (!dev_->capture_ok && !dev_->playback_ok) {
        error = "cannot open the microphone or the speakers";
        stop();
        return false;
    }
    if (!dev_->capture_ok) warning = "no microphone: you can listen but not talk";
    if (!dev_->playback_ok) warning = "no audio output: you can talk but not listen";
    running_ = true;
    return true;
}

void Engine::stop() {
    if (dev_) {
        // ma_device_uninit stops the device and waits for its callback to return.
        if (dev_->capture_ok) ma_device_uninit(&dev_->capture);
        if (dev_->playback_ok) ma_device_uninit(&dev_->playback);
        if (dev_->context_ok) ma_context_uninit(&dev_->context);
        dev_.reset();
    }
    running_ = false;
}

// ---- callbacks: copy and mix only -------------------------------------------

void Engine::on_capture(const float* in, std::size_t n) {
    if (test_tone_.load(std::memory_order_relaxed)) {
        // Test mode: the "microphone" is a table of one sine period, copied over and over.
        while (n > 0) {
            std::size_t chunk = std::min(n, tone_.size() - tone_pos_);
            std::size_t written = capture_ring_.write(tone_.data() + tone_pos_, chunk);
            if (written < chunk) capture_overflows_.fetch_add(chunk - written, std::memory_order_relaxed);
            tone_pos_ = (tone_pos_ + chunk) % tone_.size();
            n -= chunk;
        }
        return;
    }
    if (in == nullptr) return;
    std::size_t written = capture_ring_.write(in, n);
    if (written < n) capture_overflows_.fetch_add(n - written, std::memory_order_relaxed);
}

void Engine::on_playback(float* out, std::size_t n) {
    std::fill(out, out + n, 0.0f);
    bool short_read = false;
    for (auto& o : outputs_) {
        if (!o.active.load(std::memory_order_acquire)) continue;
        float gain = o.gain.load(std::memory_order_relaxed);
        for (std::size_t done = 0; done < n;) {
            std::size_t want = std::min(n - done, mix_scratch_.size());
            std::size_t got = o.ring.read(mix_scratch_.data(), want);
            mix_add(std::span(out + done, got), std::span(mix_scratch_.data(), got), gain);
            done += got;
            if (got < want) {
                short_read = true;
                break;
            }
        }
    }
    soft_limit(std::span(out, n));
    if (short_read) underruns_.fetch_add(1, std::memory_order_relaxed);
}

// ---- network thread -----------------------------------------------------------

void Engine::set_max_bitrate(std::uint32_t bps) {
    encoder_.set_bitrate(static_cast<int>(std::min<std::uint32_t>(default_bitrate, bps)));
}

void Engine::tick(VoiceSink* sink, Clock::time_point now) {
    if (volume_dirty_.exchange(false)) apply_gains();
    send_frames(sink);
    fill_outputs(now);
}

void Engine::send_frames(VoiceSink* sink) {
    while (capture_ring_.size() >= frame_samples) {
        capture_ring_.read(frame_.data(), frame_samples);
        stats_.frames_captured++;
        for (float x : frame_) {
            check_sum_ += x;
            check_sq_ += static_cast<double>(x) * x;
            check_peak_ = std::max(check_peak_, static_cast<double>(std::fabs(x)));
        }
        // Remove a DC offset before anything measures or encodes the sound.
        dc_blocker_.process(frame_);
        for (float x : frame_) check_sq_filtered_ += static_cast<double>(x) * x;
        check_samples_ += frame_samples;
        check_frames_++;
        float level = rms_dbfs(frame_);
        input_level_db_.store(level);
        gate_.set_threshold_db(threshold_db_.load());

        // This is where push-to-talk would go (v2): "open" would come from a
        // held key instead of the gate. Global hotkeys differ per platform.
        bool open = gate_.update(level);
        bool send = open && !muted_.load() && sink != nullptr;

        if (send) {
            if (!talking_.load()) encoder_.reset();   // a new talk starts clean
            std::size_t n = encoder_.encode(frame_, packet_);
            if (n > 0 && sink->send_voice(seq_, 0, std::span(packet_.data(), n))) stats_.frames_sent++;
            seq_++;
            talking_.store(true);
        } else if (talking_.load()) {
            // The talk is over (gate closed, or muted): one END frame with no
            // Opus data tells listeners to flush instead of concealing.
            if (sink != nullptr && sink->send_voice(seq_, proto::flag_end, {})) stats_.talks_ended++;
            seq_++;
            talking_.store(false);
        }
    }
}

void Engine::finish_talk(VoiceSink* sink) {
    if (!talking_.load()) return;
    if (sink != nullptr && sink->send_voice(seq_, proto::flag_end, {})) stats_.talks_ended++;
    seq_++;
    talking_.store(false);
    // Close the gate too: the next sound starts a new talk with a fresh encoder.
    gate_.close();
}

Engine::Speaker* Engine::speaker_for(std::uint16_t id, Clock::time_point now) {
    Speaker* free_slot = nullptr;
    for (std::size_t i = 0; i < max_speakers; i++) {
        Speaker& s = (*speakers_)[i];
        if (s.in_use && s.id == id) return &s;
        // A slot is only reused when the callback has played all of it.
        if (!s.in_use && !free_slot && outputs_[i].ring.size() == 0) free_slot = &s;
    }
    if (!free_slot) return nullptr;
    std::size_t i = static_cast<std::size_t>(free_slot - speakers_->data());
    free_slot->in_use = true;
    free_slot->id = id;
    free_slot->jitter.reset();
    free_slot->decoder.reset();
    free_slot->have_last_seq = false;
    free_slot->last_voice = now;
    {
        std::lock_guard lock(volume_mutex_);
        auto it = volume_.find(id);
        outputs_[i].gain.store(it == volume_.end() ? 1.0f : it->second);
    }
    outputs_[i].active.store(true, std::memory_order_release);
    return free_slot;
}

void Engine::on_voice(std::uint16_t speaker, const proto::Voice& v, Clock::time_point now) {
    Speaker* s = speaker_for(speaker, now);
    if (!s) return;   // more than 32 speakers at once: cannot happen with the server's limit
    s->last_voice = now;
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
    s->jitter.push(v.seq, v.flags, v.opus, ms);
}

void Engine::fill_outputs(Clock::time_point now) {
    for (std::size_t i = 0; i < max_speakers; i++) {
        Speaker& s = (*speakers_)[i];
        Output& o = outputs_[i];
        if (!s.in_use) {
            // A slot given up while sound was still in its ring stays active
            // until the callback has played it out.
            if (o.active.load(std::memory_order_relaxed) && o.ring.size() == 0) {
                o.active.store(false, std::memory_order_release);
            }
            continue;
        }

        while (o.ring.size() < low_water) {
            JitterBuffer::Out out = s.jitter.pop();
            if (out.kind == JitterBuffer::Kind::none) break;
            if (out.new_talk) {
                s.decoder.reset();
                s.have_last_seq = false;
            }
            bool ok = false;
            if (out.kind == JitterBuffer::Kind::frame && !out.opus.empty()) {
                ok = s.decoder.decode(out.opus, pcm_);
                if (ok) {
                    stats_.decoded++;
                    analyse_decoded(pcm_);
                } else {
                    stats_.decode_errors++;
                }
                // Frames must leave the jitter buffer in frame_seq order.
                if (s.have_last_seq && !proto::seq_newer(out.seq, s.last_played_seq)) stats_.order_errors++;
                s.have_last_seq = true;
                s.last_played_seq = out.seq;
            } else if (out.kind == JitterBuffer::Kind::frame) {
                continue;   // an END frame without Opus data: nothing to play
            }
            if (!ok) ok = s.decoder.conceal(pcm_);   // a lost frame, or one that did not decode
            if (!ok) std::fill(pcm_.begin(), pcm_.end(), 0.0f);
            o.ring.write(pcm_.data(), frame_samples);
        }

        // Give the slot back when the speaker has been quiet for a while and
        // everything was played.
        if (!s.jitter.active() && now - s.last_voice > speaker_idle && o.ring.size() == 0) {
            add(retired_jitter_, s.jitter.stats());
            s.jitter = JitterBuffer{};
            s.in_use = false;
            o.active.store(false, std::memory_order_release);
        }
    }
}

Engine::InputCheck Engine::take_input_check() {
    InputCheck c;
    c.frames = check_frames_;
    if (check_samples_ > 0) {
        auto n = static_cast<double>(check_samples_);
        auto db = [](double ms) { return ms > 1e-10 ? 10.0 * std::log10(ms) : -100.0; };
        c.dc = check_sum_ / n;
        c.raw_rms_db = db(check_sq_ / n);
        c.rms_db = db(check_sq_filtered_ / n);
        c.peak = check_peak_;
    }
    check_sum_ = check_sq_ = check_sq_filtered_ = check_peak_ = 0;
    check_samples_ = check_frames_ = 0;
    return c;
}

std::chrono::milliseconds Engine::tick_interval() const {
    for (std::size_t i = 0; i < max_speakers; i++) {
        if ((*speakers_)[i].in_use || outputs_[i].active.load(std::memory_order_relaxed)) return tick_interval_playing;
    }
    return tick_interval_quiet;
}

void Engine::analyse_decoded(std::span<const float> pcm) {
    // Only frames with sound in them: in silence (the gate's hold time) the
    // decoder's faint noise crosses zero all the time and says nothing.
    if (rms_dbfs(pcm) < -50.0f) return;
    for (float x : pcm) {
        decoded_energy_ += static_cast<double>(x) * x;
        if ((x >= 0) != (last_sample_ >= 0)) zero_crossings_++;
        last_sample_ = x;
    }
    decoded_samples_ += pcm.size();
}

void Engine::forget_speakers() {
    for (std::size_t i = 0; i < max_speakers; i++) {
        Speaker& s = (*speakers_)[i];
        if (!s.in_use) continue;
        add(retired_jitter_, s.jitter.stats());
        s.jitter = JitterBuffer{};
        s.in_use = false;
        // The output stays active until the callback has played its ring
        // out (fill_outputs switches it off then); only the reader may empty it.
    }
    std::lock_guard lock(volume_mutex_);
    volume_.clear();
}

void Engine::set_speaker_volume(std::uint16_t id, float db, bool muted) {
    {
        std::lock_guard lock(volume_mutex_);
        volume_[id] = muted ? 0.0f : db_to_gain(db);
    }
    volume_dirty_.store(true);
}

void Engine::apply_gains() {
    std::lock_guard lock(volume_mutex_);
    for (std::size_t i = 0; i < max_speakers; i++) {
        if (!(*speakers_)[i].in_use) continue;
        auto it = volume_.find((*speakers_)[i].id);
        outputs_[i].gain.store(it == volume_.end() ? 1.0f : it->second);
    }
}

Stats Engine::stats() const {
    Stats s = stats_;
    s.capture_overflows = capture_overflows_.load();
    s.playback_underruns = underruns_.load();
    s.jitter = retired_jitter_;
    for (const auto& sp : *speakers_) {
        if (sp.in_use) add(s.jitter, sp.jitter.stats());
    }
    if (decoded_samples_ > 0) {
        double rms = std::sqrt(decoded_energy_ / static_cast<double>(decoded_samples_));
        s.decoded_rms_db = rms > 1e-5 ? 20.0 * std::log10(rms) : -100.0;
        // Two zero crossings per period.
        s.decoded_freq_hz = static_cast<double>(zero_crossings_) / 2.0 /
                            (static_cast<double>(decoded_samples_) / sample_rate);
    }
    return s;
}

}   // namespace audio
