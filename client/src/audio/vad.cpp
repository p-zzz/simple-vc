#include "audio/vad.hpp"

#include <cmath>

namespace audio {

void DcBlocker::process(std::span<float> frame) {
    constexpr float r = 0.995f;
    if (!primed_ && !frame.empty()) {
        x1_ = frame[0];
        primed_ = true;
    }
    for (float& x : frame) {
        float y = x - x1_ + r * y1_;
        x1_ = x;
        y1_ = y;
        x = y;
    }
}

float rms_dbfs(std::span<const float> frame) {
    if (frame.empty()) return -100.0f;
    double sum = 0;
    for (float x : frame) sum += static_cast<double>(x) * x;
    double rms = std::sqrt(sum / static_cast<double>(frame.size()));
    if (rms < 1e-5) return -100.0f;
    return static_cast<float>(20.0 * std::log10(rms));
}

bool VoiceGate::update(float level_db) {
    if (level_db >= threshold_db_) {
        open_ = true;
        hold_left_ = hold_frames;
    } else if (open_) {
        // hold_frames quiet frames are still sent, then the gate closes.
        if (hold_left_ == 0) open_ = false;
        else hold_left_--;
    }
    return open_;
}

}   // namespace audio
