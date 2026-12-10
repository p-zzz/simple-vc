#pragma once
// Thin wrappers around libopus with the settings of the protocol
// (section 1 and brief 3.3): 48 kHz, mono, 20 ms frames of 960 samples,
// OPUS_APPLICATION_VOIP, complexity 5, constant bitrate, no in-band FEC.
// Lost frames are covered by Opus' packet loss concealment (PLC) only.
//
// Not thread-safe; each encoder or decoder belongs to one thread.

#include <cstddef>
#include <cstdint>
#include <span>

struct OpusEncoder;
struct OpusDecoder;

namespace audio {

inline constexpr int sample_rate       = 48000;
inline constexpr std::size_t frame_samples = 960;    // 20 ms at 48 kHz
inline constexpr int default_bitrate   = 32000;
// Largest Opus frame we produce or accept. VOICE carries at most
// 1173 - 3 bytes; at 32 kbit/s CBR a frame is about 80 bytes.
inline constexpr std::size_t max_opus_bytes = 1170;

class Encoder {
public:
    Encoder();
    ~Encoder();
    Encoder(const Encoder&) = delete;
    Encoder& operator=(const Encoder&) = delete;

    bool ok() const { return enc_ != nullptr; }
    // Bits per second; the caller keeps it at or below WELCOME's max_bitrate.
    void set_bitrate(int bps);
    // Forget the previous talk, so a new one starts clean.
    void reset();
    // Encodes one 960-sample frame into out. Returns the byte count, or 0 on error.
    std::size_t encode(std::span<const float> frame, std::span<std::uint8_t> out);

private:
    OpusEncoder* enc_ = nullptr;
};

class Decoder {
public:
    Decoder();
    ~Decoder();
    Decoder(const Decoder&) = delete;
    Decoder& operator=(const Decoder&) = delete;

    bool ok() const { return dec_ != nullptr; }
    void reset();
    // Decodes one frame into out (960 samples). Returns false on a broken frame.
    bool decode(std::span<const std::uint8_t> opus, std::span<float> out);
    // Packet loss concealment: Opus' best guess for a missing frame.
    bool conceal(std::span<float> out);

private:
    OpusDecoder* dec_ = nullptr;
};

}   // namespace audio
