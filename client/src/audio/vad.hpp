#pragma once
// Voice activation: the level of each 20 ms frame against a threshold, with
// a hold time so the gate does not close between words.

#include <span>

namespace audio {

// Removes a constant offset (DC) from the microphone signal. Some built-in
// microphones deliver their signal shifted away from zero; the offset counts
// fully in the level and can hide speech completely. A one-pole high-pass:
//   y[n] = x[n] - x[n-1] + r * y[n-1],  r = 0.995 (corner about 40 Hz at 48 kHz)
// Speech is well above that, so it passes unchanged.
class DcBlocker {
public:
    void process(std::span<float> frame);
    void reset() { x1_ = 0; y1_ = 0; primed_ = false; }

private:
    float x1_ = 0;
    float y1_ = 0;
    // Starts from the first sample, not from zero: otherwise a large offset
    // would look like a loud sound for the first fraction of a second, and
    // open the voice gate right after connecting.
    bool primed_ = false;
};

// Root mean square level in dB relative to full scale (0 dBFS = a full-scale
// square wave). Silence gives -100.
float rms_dbfs(std::span<const float> frame);

class VoiceGate {
public:
    static constexpr float default_threshold_db = -45.0f;
    static constexpr int hold_frames = 15;   // 300 ms after the level drops

    void set_threshold_db(float db) { threshold_db_ = db; }
    float threshold_db() const { return threshold_db_; }

    // Feed one frame's level; returns whether the gate is open for this frame.
    bool update(float level_db);
    bool open() const { return open_; }
    void close() { open_ = false; hold_left_ = 0; }

private:
    float threshold_db_ = default_threshold_db;
    bool open_ = false;
    int hold_left_ = 0;
};

}   // namespace audio
