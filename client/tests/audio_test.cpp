// Ring buffer, voice gate, mixer, Opus, and the whole engine without hardware:
// the callbacks are called directly, as the sound card would.

#include <doctest.h>

#include <algorithm>
#include <cmath>
#include <numbers>
#include <thread>
#include <vector>

#include "audio/engine.hpp"
#include "audio/mixer.hpp"
#include "audio/opus_codec.hpp"
#include "audio/ring.hpp"
#include "audio/vad.hpp"

namespace {

std::vector<float> sine(std::size_t n, double hz, float amp, std::size_t start = 0) {
    std::vector<float> v(n);
    for (std::size_t i = 0; i < n; i++) {
        v[i] = amp * static_cast<float>(std::sin(2 * std::numbers::pi * hz * static_cast<double>(start + i) / 48000.0));
    }
    return v;
}

// Collects what an engine sends, like a connection would.
struct Capture : audio::VoiceSink {
    struct Frame {
        std::uint16_t seq;
        std::uint8_t flags;
        std::vector<std::uint8_t> opus;
    };
    std::vector<Frame> frames;
    bool send_voice(std::uint16_t seq, std::uint8_t flags, std::span<const std::uint8_t> opus) override {
        frames.push_back({seq, flags, {opus.begin(), opus.end()}});
        return true;
    }
};

}   // namespace

TEST_CASE("ring: write, read, full, empty, wrap") {
    audio::FloatRing r(5);   // rounded up to 8
    CHECK(r.capacity() == 8);
    std::vector<float> in = {1, 2, 3, 4, 5, 6};
    CHECK(r.write(in.data(), 6) == 6);
    CHECK(r.write(in.data(), 6) == 2);   // only 2 places left
    CHECK(r.size() == 8);
    std::vector<float> out(8);
    CHECK(r.read(out.data(), 5) == 5);
    CHECK(out[0] == 1);
    CHECK(out[4] == 5);
    CHECK(r.write(in.data(), 3) == 3);   // wraps around
    CHECK(r.read(out.data(), 8) == 6);
    CHECK(out[0] == 6);
    CHECK(out[2] == 2);
    CHECK(out[5] == 3);
    CHECK(r.read(out.data(), 1) == 0);
}

TEST_CASE("ring: one writer thread, one reader thread, nothing lost or reordered") {
    audio::FloatRing r(256);
    constexpr int total = 200000;
    std::thread writer([&] {
        float v = 0;
        while (v < total) {
            if (r.write(&v, 1) == 1) v += 1;
        }
    });
    float expect = 0;
    bool ok = true;
    std::vector<float> buf(64);
    while (expect < total) {
        std::size_t n = r.read(buf.data(), buf.size());
        for (std::size_t i = 0; i < n; i++) {
            if (buf[i] != expect) ok = false;
            expect += 1;
        }
    }
    writer.join();
    CHECK(ok);
}

TEST_CASE("level and voice gate with 300 ms hold") {
    CHECK(audio::rms_dbfs(std::vector<float>(960, 0.0f)) == -100.0f);
    // A full-scale sine is 1/sqrt(2) RMS: -3 dBFS.
    CHECK(audio::rms_dbfs(sine(960, 400, 1.0f)) == doctest::Approx(-3.01).epsilon(0.01));

    audio::VoiceGate g;
    g.set_threshold_db(-40);
    CHECK_FALSE(g.update(-60));
    CHECK(g.update(-20));
    // 15 quiet frames are still sent (the hold), the 16th closes the gate.
    for (int i = 0; i < audio::VoiceGate::hold_frames; i++) CHECK(g.update(-60));
    CHECK_FALSE(g.update(-60));
    // A word in the hold time keeps it open.
    CHECK(g.update(-20));
    for (int i = 0; i < 10; i++) g.update(-60);
    CHECK(g.update(-30));
    for (int i = 0; i < 14; i++) CHECK(g.update(-60));
}

TEST_CASE("mixer: gain, sum, soft limit") {
    CHECK(audio::db_to_gain(0) == doctest::Approx(1.0));
    CHECK(audio::db_to_gain(-20) == doctest::Approx(0.1));
    CHECK(audio::db_to_gain(6) == doctest::Approx(1.995).epsilon(0.001));
    CHECK(audio::db_to_gain(-100) == doctest::Approx(audio::db_to_gain(-30)));   // clamped
    CHECK(audio::db_to_gain(50) == doctest::Approx(audio::db_to_gain(12)));

    std::vector<float> acc(4, 0.1f), src = {1, 2, 3, 4};
    audio::mix_add(acc, src, 0.5f);
    CHECK(acc[0] == doctest::Approx(0.6));
    CHECK(acc[3] == doctest::Approx(2.1));

    // Below the knee nothing changes; above it never reaches 1.0, and it is
    // monotonic and symmetric.
    CHECK(audio::soft_limit(0.5f) == 0.5f);
    CHECK(audio::soft_limit(-0.8f) == -0.8f);
    float prev = 0;
    for (float x = 0.0f; x < 20.0f; x += 0.01f) {
        float y = audio::soft_limit(x);
        CHECK(y <= 1.0f);
        CHECK(y >= prev);
        CHECK(audio::soft_limit(-x) == -y);
        prev = y;
    }
}

TEST_CASE("opus: CBR frames decode back to the same tone") {
    audio::Encoder enc;
    audio::Decoder dec;
    REQUIRE(enc.ok());
    REQUIRE(dec.ok());
    std::vector<std::uint8_t> pkt(audio::max_opus_bytes);
    std::vector<float> out(audio::frame_samples);
    std::size_t first_size = 0;
    double energy = 0;
    for (int f = 0; f < 50; f++) {
        auto in = sine(audio::frame_samples, 400, 0.3f, static_cast<std::size_t>(f) * audio::frame_samples);
        std::size_t n = enc.encode(in, pkt);
        REQUIRE(n > 0);
        if (f == 0) first_size = n;
        CHECK(n == first_size);   // constant bitrate: same size every frame
        REQUIRE(dec.decode(std::span(pkt.data(), n), out));
        if (f >= 10) energy += audio::rms_dbfs(out);
    }
    CHECK(first_size == 80);   // 32 kbit/s * 20 ms / 8
    CHECK(energy / 40 == doctest::Approx(audio::rms_dbfs(sine(960, 400, 0.3f))).epsilon(0.1));
    CHECK(dec.conceal(out));
    CHECK_FALSE(dec.decode(std::vector<std::uint8_t>{}, out));
    // Bitrate follows the server's limit.
    enc.set_bitrate(16000);
    CHECK(enc.encode(sine(960, 400, 0.3f), pkt) == 40);
}

TEST_CASE("engine: small enough to be a local variable") {
    // Windows gives a thread a 1 MB stack. The big parts (32 jitter buffers)
    // must live on the heap, or a few Engines on the stack overflow it.
    CHECK(sizeof(audio::Engine) < 64 * 1024);
}

TEST_CASE("engine: microphone to VOICE to speakers, without hardware") {
    audio::Engine talker, listener;
    Capture net;
    auto t = audio::Clock::now();

    // Silence: the gate stays shut, nothing is sent.
    std::vector<float> quiet(audio::frame_samples, 0.0f);
    talker.on_capture(quiet.data(), quiet.size());
    talker.tick(&net, t);
    CHECK(net.frames.empty());
    CHECK(talker.input_level_db() == -100.0f);

    // 1 s of tone, then silence: 50 frames, the 300 ms hold, then one END.
    for (int f = 0; f < 50; f++) {
        auto s = sine(audio::frame_samples, 400, 0.3f, static_cast<std::size_t>(f) * audio::frame_samples);
        talker.on_capture(s.data(), s.size());
        talker.tick(&net, t);
    }
    CHECK(talker.talking());
    for (int f = 0; f < 20; f++) {
        talker.on_capture(quiet.data(), quiet.size());
        talker.tick(&net, t);
    }
    CHECK_FALSE(talker.talking());
    // 50 tone frames, the hold, one END. The tone stops dead (to exact
    // zero), so the DC blocker's short decay can keep one more frame above
    // the threshold before the hold starts.
    REQUIRE(net.frames.size() >= 50 + audio::VoiceGate::hold_frames + 1);
    REQUIRE(net.frames.size() <= 50 + audio::VoiceGate::hold_frames + 2);
    for (std::size_t i = 1; i < net.frames.size(); i++) {
        CHECK(net.frames[i].seq == static_cast<std::uint16_t>(net.frames[0].seq + i));
    }
    CHECK(net.frames.back().flags == proto::flag_end);
    CHECK(net.frames.back().opus.empty());
    CHECK(talker.stats().talks_ended == 1);

    // The listener gets them (as if from speaker 7), one every 20 ms as on
    // the network, and the "sound card" asks for 10 ms at a time.
    std::vector<float> out(480);
    double peak = 0;
    auto play_10ms = [&] {
        listener.tick(nullptr, t);
        listener.on_playback(out.data(), out.size());
        for (float x : out) peak = std::max(peak, static_cast<double>(std::fabs(x)));
    };
    for (const auto& f : net.frames) {
        listener.on_voice(7, proto::Voice{f.seq, f.flags, f.opus}, t);
        play_10ms();
        play_10ms();
    }
    for (int i = 0; i < 50; i++) play_10ms();
    auto st = listener.stats();
    CHECK(st.decoded == net.frames.size() - 1);   // all but the END
    CHECK(st.order_errors == 0);
    CHECK(st.jitter.concealed == 0);
    CHECK(st.jitter.ends == 1);
    CHECK(st.decoded_freq_hz == doctest::Approx(400).epsilon(0.05));
    CHECK(peak > 0.2);
    CHECK(peak <= 1.0);

    SUBCASE("leaving while talking sends one END") {
        Capture n2;
        audio::Engine e;
        for (int f = 0; f < 5; f++) {
            auto s = sine(960, 400, 0.3f);
            e.on_capture(s.data(), s.size());
            e.tick(&n2, t);
        }
        REQUIRE(e.talking());
        e.finish_talk(&n2);
        CHECK_FALSE(e.talking());
        REQUIRE(n2.frames.size() == 6);
        CHECK(n2.frames.back().flags == proto::flag_end);
        CHECK(n2.frames.back().seq == static_cast<std::uint16_t>(n2.frames[4].seq + 1));
        e.finish_talk(&n2);   // not talking any more: nothing
        CHECK(n2.frames.size() == 6);
    }
        SUBCASE("muting while talking sends one END, then nothing") {
        Capture n2;
        audio::Engine e;
        for (int f = 0; f < 5; f++) {
            auto s = sine(960, 400, 0.3f);
            e.on_capture(s.data(), s.size());
            e.tick(&n2, t);
        }
        e.set_muted(true);
        for (int f = 0; f < 5; f++) {
            auto s = sine(960, 400, 0.3f);
            e.on_capture(s.data(), s.size());
            e.tick(&n2, t);
        }
        REQUIRE(n2.frames.size() == 6);
        CHECK(n2.frames.back().flags == proto::flag_end);
    }
}

TEST_CASE("engine: per-person volume and mute are applied in the mix") {
    audio::Engine talker, listener;
    Capture net;
    auto t = audio::Clock::now();
    for (int f = 0; f < 30; f++) {
        auto s = sine(960, 400, 0.3f, static_cast<std::size_t>(f) * 960);
        talker.on_capture(s.data(), s.size());
        talker.tick(&net, t);
    }
    auto play_peak = [&](std::uint16_t id) {
        std::vector<float> out(480);
        double peak = 0;
        auto play_10ms = [&] {
            listener.tick(nullptr, t);
            listener.on_playback(out.data(), out.size());
            for (float x : out) peak = std::max(peak, static_cast<double>(std::fabs(x)));
        };
        for (const auto& f : net.frames) {
            listener.on_voice(id, proto::Voice{f.seq, f.flags, f.opus}, t);
            play_10ms();
            play_10ms();
        }
        for (int i = 0; i < 20; i++) play_10ms();
        listener.forget_speakers();
        for (int i = 0; i < 20; i++) listener.on_playback(out.data(), out.size());   // drain
        return peak;
    };
    double normal = play_peak(3);
    listener.set_speaker_volume(4, -20, false);
    double quieter = play_peak(4);
    CHECK(quieter == doctest::Approx(normal * 0.1).epsilon(0.15));
    listener.set_speaker_volume(5, 0, true);
    CHECK(play_peak(5) == 0.0);
}

TEST_CASE("DC blocker: removes an offset, keeps the voice band") {
    audio::DcBlocker dc;
    // A tone of -13.5 dBFS riding on an offset of 0.25.
    std::vector<float> f;
    double after = 0;
    for (int frame = 0; frame < 50; frame++) {
        f = sine(960, 400, 0.3f, static_cast<std::size_t>(frame) * 960);
        for (float& x : f) x += 0.25f;
        if (frame == 0) CHECK(audio::rms_dbfs(f) > -10.0f);   // the offset dominates the level
        dc.process(f);
        after = audio::rms_dbfs(f);
    }
    // After the filter settles, only the tone is left.
    CHECK(after == doctest::Approx(audio::rms_dbfs(sine(960, 400, 0.3f))).epsilon(0.02));

    // A pure offset goes to (almost) nothing: the gate stays closed.
    audio::DcBlocker dc2;
    std::vector<float> flat(960, 0.2f);
    for (int frame = 0; frame < 50; frame++) {
        std::fill(flat.begin(), flat.end(), 0.2f);
        dc2.process(flat);
    }
    CHECK(audio::rms_dbfs(flat) < -60.0f);
}

TEST_CASE("engine: a microphone with a DC offset does not open the gate") {
    audio::Engine e;
    Capture net;
    auto t = audio::Clock::now();
    std::vector<float> offset(960, 0.2f);   // -14 dBFS of pure offset
    for (int f = 0; f < 100; f++) {
        e.on_capture(offset.data(), offset.size());
        e.tick(&net, t);
    }
    // The filter starts at the first sample, so even the first frames are quiet.
    CHECK(e.input_level_db() < -60.0f);
    CHECK_FALSE(e.talking());
    CHECK(net.frames.empty());   // not even a blip at the start
    auto c = e.take_input_check();
    CHECK(c.frames == 100);
    CHECK(c.dc == doctest::Approx(0.2));
    CHECK(c.raw_rms_db == doctest::Approx(-14.0).epsilon(0.01));
}
