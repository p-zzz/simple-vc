#include "audio/mixer.hpp"

#include <algorithm>
#include <cmath>

namespace audio {

namespace {
constexpr float knee = 0.8f;
}

float db_to_gain(float db) {
    return std::pow(10.0f, std::clamp(db, min_gain_db, max_gain_db) / 20.0f);
}

void mix_add(std::span<float> acc, std::span<const float> src, float gain) {
    std::size_t n = std::min(acc.size(), src.size());
    for (std::size_t i = 0; i < n; i++) acc[i] += src[i] * gain;
}

float soft_limit(float x) {
    float a = std::fabs(x);
    if (a <= knee) return x;
    // Same slope (1) at the knee, then tanh flattens it out below 1.0.
    float y = knee + (1.0f - knee) * std::tanh((a - knee) / (1.0f - knee));
    return x < 0 ? -y : y;
}

void soft_limit(std::span<float> buf) {
    for (float& x : buf) x = soft_limit(x);
}

}   // namespace audio
