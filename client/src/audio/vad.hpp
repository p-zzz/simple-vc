#pragma once
// Voice activation: the level of each 20 ms frame against a threshold, with
// a hold time so the gate does not close between words.

#include <span>

namespace audio {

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
