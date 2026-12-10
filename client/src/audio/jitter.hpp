#pragma once
// Jitter buffer for one speaker.
//
// VOICE frames arrive with uneven delay and sometimes out of order. The
// buffer holds a few of them back, puts them in frame_seq order and hands out
// exactly one per 20 ms of playback: pop() is called whenever the playback
// side needs the next 20 ms, so the sound card's clock drives it.
//
// States:
//   idle       nothing to play.
//   buffering  a talk started; wait until `target` frames are here (or END).
//   playing    one frame per pop(). A missing frame becomes Opus concealment.
//              If nothing at all is buffered (an underrun: the sender's clock
//              is a bit slower than ours, or the network stalled), it conceals
//              without skipping and refills to the target before going on.
//              END: play the rest of what is buffered (missing frames are
//              skipped, not concealed), then back to idle.
//
// The target delay starts at 3 frames (60 ms) and adapts between 2 and 6
// (40 to 120 ms), once per talk: up after a talk in which a frame came too
// late or the buffer ran dry, down after a long talk in which every frame
// had room to spare.
// Changing it only between talks means it never stretches or cuts speech.
//
// frame_seq comparisons are wrap-aware (protocol section 5): 0 follows 65535.
//
// No allocation after construction, no locks, no clock: the caller passes the
// time. Used on the network thread only.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "audio/opus_codec.hpp"

namespace audio {

class JitterBuffer {
public:
    static constexpr std::size_t capacity = 16;   // frames (320 ms)
    static constexpr int min_target   = 2;
    static constexpr int start_target = 3;
    static constexpr int max_target   = 6;
    // Missing frames in a row, with nothing newer buffered, before the talk
    // counts as over (its END was lost, or the speaker's network died).
    static constexpr int max_conceal  = 5;
    // After a talk ended, frames that are not newer than its last frame are
    // stragglers of that talk for this long, and are dropped.
    static constexpr std::int64_t straggler_ms = 1000;

    enum class Kind { none, frame, conceal };
    struct Out {
        Kind kind = Kind::none;
        std::span<const std::uint8_t> opus;   // for Kind::frame; valid until the next push/pop
        std::uint16_t seq = 0;
        bool new_talk = false;                // first output of a talk: reset the decoder
    };

    struct Stats {
        std::uint64_t pushed = 0;
        std::uint64_t played = 0;      // real frames handed out
        std::uint64_t concealed = 0;   // frames made up by Opus (losses and underruns)
        std::uint64_t late = 0;        // arrived after their turn: dropped
        std::uint64_t stale = 0;       // stragglers of an ended talk: dropped
        std::uint64_t skipped = 0;     // thrown away to cut latency, or gaps after END
        std::uint64_t talks = 0;       // talks started
        std::uint64_t ends = 0;        // talks ended by END
        std::uint64_t lost_ends = 0;   // talks ended by silence (END never came)
    };

    // A frame from the network. now_ms: any steady clock in milliseconds.
    void push(std::uint16_t seq, std::uint8_t flags, std::span<const std::uint8_t> opus, std::int64_t now_ms);
    // The next 20 ms.
    Out pop();
    // Forget everything (the speaker left, or we disconnected). Keeps the target.
    void reset();

    bool active() const { return state_ != State::idle; }
    int target() const { return target_; }
    std::size_t buffered() const { return count_; }
    const Stats& stats() const { return stats_; }

private:
    enum class State { idle, buffering, playing };

    struct Slot {
        bool used = false;
        std::uint16_t seq = 0;
        std::uint8_t flags = 0;
        std::uint16_t len = 0;
        std::array<std::uint8_t, max_opus_bytes> data{};
    };

    void start_talk(std::uint16_t seq);
    void store(std::uint16_t seq, std::uint8_t flags, std::span<const std::uint8_t> opus, std::int64_t now_ms);
    void end_talk(bool by_end);
    void clear_slots();
    Slot& slot(std::uint16_t seq) { return slots_[seq % capacity]; }
    Out take(Slot& s);
    Out conceal_here();   // concealment for next_, without moving on

    State state_ = State::idle;
    std::array<Slot, capacity> slots_{};
    std::size_t count_ = 0;          // used slots
    std::uint16_t next_ = 0;         // the frame_seq pop() plays next
    std::uint16_t newest_ = 0;       // newest frame_seq stored in this talk
    bool end_known_ = false;         // END of this talk is buffered
    bool new_talk_ = false;
    int conceal_run_ = 0;
    bool refilling_ = false;         // after an underrun: wait for target frames
    std::int64_t last_push_ms_ = 0;

    // The talk that ended last, to recognise its stragglers.
    bool have_ended_ = false;
    std::uint16_t ended_seq_ = 0;
    std::int64_t ended_ms_ = 0;

    // Adaptation, per talk.
    int target_ = start_target;
    bool late_in_talk_ = false;
    int min_ahead_ = capacity;       // smallest room (frames) a frame arrived with
    std::uint64_t talk_frames_ = 0;

    Stats stats_;
};

}   // namespace audio
