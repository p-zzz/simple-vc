#include "audio/opus_codec.hpp"

#include <algorithm>

#include <opus.h>

namespace audio {

Encoder::Encoder() {
    int err = 0;
    enc_ = opus_encoder_create(sample_rate, 1, OPUS_APPLICATION_VOIP, &err);
    if (err != OPUS_OK) {
        enc_ = nullptr;
        return;
    }
    opus_encoder_ctl(enc_, OPUS_SET_COMPLEXITY(5));
    opus_encoder_ctl(enc_, OPUS_SET_VBR(0));                 // CBR: same size every frame
    opus_encoder_ctl(enc_, OPUS_SET_INBAND_FEC(0));          // PLC only
    opus_encoder_ctl(enc_, OPUS_SET_PACKET_LOSS_PERC(0));
    opus_encoder_ctl(enc_, OPUS_SET_SIGNAL(OPUS_SIGNAL_VOICE));
    opus_encoder_ctl(enc_, OPUS_SET_BITRATE(default_bitrate));
}

Encoder::~Encoder() {
    if (enc_) opus_encoder_destroy(enc_);
}

void Encoder::set_bitrate(int bps) {
    if (enc_) opus_encoder_ctl(enc_, OPUS_SET_BITRATE(std::clamp(bps, 6000, 510000)));
}

void Encoder::reset() {
    if (enc_) opus_encoder_ctl(enc_, OPUS_RESET_STATE);
}

std::size_t Encoder::encode(std::span<const float> frame, std::span<std::uint8_t> out) {
    if (!enc_ || frame.size() != frame_samples) return 0;
    opus_int32 n = opus_encode_float(enc_, frame.data(), static_cast<int>(frame_samples), out.data(),
                                     static_cast<opus_int32>(std::min(out.size(), max_opus_bytes)));
    return n > 0 ? static_cast<std::size_t>(n) : 0;
}

Decoder::Decoder() {
    int err = 0;
    dec_ = opus_decoder_create(sample_rate, 1, &err);
    if (err != OPUS_OK) dec_ = nullptr;
}

Decoder::~Decoder() {
    if (dec_) opus_decoder_destroy(dec_);
}

void Decoder::reset() {
    if (dec_) opus_decoder_ctl(dec_, OPUS_RESET_STATE);
}

bool Decoder::decode(std::span<const std::uint8_t> opus, std::span<float> out) {
    if (!dec_ || out.size() < frame_samples || opus.empty()) return false;
    int n = opus_decode_float(dec_, opus.data(), static_cast<opus_int32>(opus.size()), out.data(),
                              static_cast<int>(frame_samples), 0);
    return n == static_cast<int>(frame_samples);
}

bool Decoder::conceal(std::span<float> out) {
    if (!dec_ || out.size() < frame_samples) return false;
    // A null packet asks Opus to conceal a lost frame of frame_samples.
    int n = opus_decode_float(dec_, nullptr, 0, out.data(), static_cast<int>(frame_samples), 0);
    return n == static_cast<int>(frame_samples);
}

}   // namespace audio
