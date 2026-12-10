#pragma once
// The arithmetic of the playback mix. Used inside the playback callback, so
// everything here is plain loops: no allocation, no locks.

#include <span>

namespace audio {

// -30 dB .. +12 dB as a linear factor (brief 3.2). Out-of-range values are clamped.
float db_to_gain(float db);
inline constexpr float min_gain_db = -30.0f;
inline constexpr float max_gain_db = 12.0f;

// acc[i] += src[i] * gain
void mix_add(std::span<float> acc, std::span<const float> src, float gain);

// Soft limiter: unchanged up to 0.8, then bends smoothly towards 1.0, so a
// loud sum never clips hard (no harsh digital distortion).
void soft_limit(std::span<float> buf);
float soft_limit(float x);

}   // namespace audio
