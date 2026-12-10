#include "audio/jitter.hpp"

#include <algorithm>

#include "proto/proto.hpp"

namespace audio {

namespace {

// Distance from b to a in frames (negative: a is older), wrap-aware.
int ahead(std::uint16_t a, std::uint16_t b) { return proto::seq_diff(a, b); }

// A talk this long (1 s of speech) tells enough about the network to lower the delay.
constexpr std::uint64_t frames_to_lower = 50;

}   // namespace

void JitterBuffer::clear_slots() {
    for (auto& s : slots_) s.used = false;
    count_ = 0;
}

void JitterBuffer::reset() {
    clear_slots();
    state_ = State::idle;
    end_known_ = false;
    conceal_run_ = 0;
    refilling_ = false;
    have_ended_ = false;
}

void JitterBuffer::start_talk(std::uint16_t seq) {
    clear_slots();
    state_ = State::buffering;
    next_ = seq;
    newest_ = seq;
    end_known_ = false;
    new_talk_ = true;
    conceal_run_ = 0;
    refilling_ = false;
    late_in_talk_ = false;
    min_ahead_ = capacity;
    talk_frames_ = 0;
    stats_.talks++;
}

void JitterBuffer::store(std::uint16_t seq, std::uint8_t flags, std::span<const std::uint8_t> opus,
                         std::int64_t now_ms) {
    Slot& s = slot(seq);
    if (s.used && s.seq == seq) return;   // a duplicate: keep the first
    if (!s.used) count_++;
    s.used = true;
    s.seq = seq;
    s.flags = flags;
    s.len = static_cast<std::uint16_t>(opus.size());
    std::copy(opus.begin(), opus.end(), s.data.begin());
    if (proto::seq_newer(seq, newest_)) newest_ = seq;
    if (flags & proto::flag_end) end_known_ = true;
    last_push_ms_ = now_ms;
}

void JitterBuffer::push(std::uint16_t seq, std::uint8_t flags, std::span<const std::uint8_t> opus,
                        std::int64_t now_ms) {
    if (opus.size() > max_opus_bytes) return;
    stats_.pushed++;

    if (state_ == State::idle) {
        // Frames of the talk that just ended, arriving late: not a new talk.
        // After a while any frame_seq starts a new talk, so a speaker whose
        // app restarted (and whose frame_seq jumped back) is heard again.
        if (have_ended_ && now_ms - ended_ms_ < straggler_ms && !proto::seq_newer(seq, ended_seq_)) {
            stats_.stale++;
            return;
        }
        start_talk(seq);
        store(seq, flags, opus, now_ms);
        return;
    }

    int d = ahead(seq, next_);
    if (d >= static_cast<int>(capacity) || d <= -static_cast<int>(capacity)) {
        // Far from where we are: the speaker started over (a new talk whose
        // END we missed, or a restarted app). Follow the new numbers.
        end_talk(false);
        start_talk(seq);
        store(seq, flags, opus, now_ms);
        return;
    }

    if (state_ == State::buffering) {
        if (d < 0) {
            // Older than the first frame we saw, but nothing is played yet:
            // start the talk earlier, if everything still fits.
            if (ahead(newest_, seq) >= static_cast<int>(capacity)) {
                stats_.late++;
                return;
            }
            next_ = seq;
        }
        store(seq, flags, opus, now_ms);
        return;
    }

    // playing
    if (d < 0) {
        stats_.late++;   // its turn has passed (it was concealed or skipped)
        late_in_talk_ = true;
        return;
    }
    min_ahead_ = std::min(min_ahead_, d);
    store(seq, flags, opus, now_ms);
}

void JitterBuffer::end_talk(bool by_end) {
    if (state_ == State::idle) return;
    if (by_end) stats_.ends++;
    else stats_.lost_ends++;

    // Adapt for the next talk.
    if (late_in_talk_) {
        target_ = std::min(target_ + 1, max_target);
    } else if (talk_frames_ >= frames_to_lower && min_ahead_ >= 2) {
        target_ = std::max(target_ - 1, min_target);
    }

    // The newest frame that really arrived marks the end, not next_: after a
    // lost END, concealment has moved next_ past what the speaker sent, and
    // their next talk continues right after newest_.
    have_ended_ = true;
    ended_seq_ = newest_;
    ended_ms_ = last_push_ms_;
    clear_slots();
    state_ = State::idle;
    end_known_ = false;
}

JitterBuffer::Out JitterBuffer::conceal_here() {
    Out o;
    o.kind = Kind::conceal;
    o.seq = next_;
    o.new_talk = new_talk_;
    new_talk_ = false;
    stats_.concealed++;
    return o;
}

JitterBuffer::Out JitterBuffer::take(Slot& s) {
    Out o;
    o.kind = Kind::frame;
    o.opus = std::span<const std::uint8_t>(s.data.data(), s.len);
    o.seq = s.seq;
    o.new_talk = new_talk_;
    new_talk_ = false;
    s.used = false;
    count_--;
    next_ = static_cast<std::uint16_t>(s.seq + 1);
    conceal_run_ = 0;
    talk_frames_++;
    stats_.played++;
    if (s.flags & proto::flag_end) end_talk(true);
    return o;
}

JitterBuffer::Out JitterBuffer::pop() {
    if (state_ == State::idle) return {};

    if (state_ == State::buffering) {
        if (count_ < static_cast<std::size_t>(target_) && !end_known_) return {};
        state_ = State::playing;
    }

    // Too much delay piled up (a burst after a stall): skip the oldest frames
    // down to the target, so we do not lag behind for the rest of the talk.
    if (!end_known_ && count_ > static_cast<std::size_t>(target_ + 3)) {
        while (count_ > static_cast<std::size_t>(target_)) {
            Slot& s = slot(next_);
            if (s.used && s.seq == next_) {
                s.used = false;
                count_--;
                stats_.skipped++;
            }
            next_++;
        }
    }

    if (refilling_) {
        if (count_ < static_cast<std::size_t>(target_) && !end_known_) {
            if (++conceal_run_ > max_conceal) {
                end_talk(false);
                return {};
            }
            return conceal_here();
        }
        refilling_ = false;
    }

    Slot& s = slot(next_);
    if (s.used && s.seq == next_) return take(s);

    if (end_known_) {
        // The speaker stopped and the END is here: play what is left, skip
        // the holes, never invent sound after the end.
        for (std::size_t i = 1; i < capacity; i++) {
            auto seq = static_cast<std::uint16_t>(next_ + i);
            Slot& n = slot(seq);
            if (n.used && n.seq == seq) {
                stats_.skipped += i;
                return take(n);
            }
        }
        end_talk(true);   // cannot happen (END is buffered), but never get stuck
        return {};
    }

    if (count_ == 0) {
        // Underrun: nothing is here, not even later frames. Either the next
        // frame is only late (the sender's clock runs a little slower than
        // our sound card, or the network stalls), or the talk is over and its
        // END was lost. Conceal, but keep waiting for the same frame_seq
        // instead of skipping it, and refill to the target before going on:
        // skipping would turn every following frame into a "late" one.
        late_in_talk_ = true;
        refilling_ = true;
        if (++conceal_run_ > max_conceal) {
            end_talk(false);
            return {};
        }
        return conceal_here();
    }

    // A lost (or very late) frame: let Opus fill the gap.
    Out o;
    o.kind = Kind::conceal;
    o.seq = next_;
    o.new_talk = new_talk_;
    new_talk_ = false;
    next_++;
    stats_.concealed++;
    return o;
}

}   // namespace audio
