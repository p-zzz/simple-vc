// The jitter buffer: order, loss, END, frame_seq wrap, stragglers, adaptation.

#include <doctest.h>

#include <vector>

#include "audio/jitter.hpp"
#include "proto/proto.hpp"

using audio::JitterBuffer;
using Kind = JitterBuffer::Kind;

namespace {

// One byte of "Opus" that is the low byte of the frame_seq, so each output
// can be traced back to its frame.
void push(JitterBuffer& jb, std::uint16_t seq, std::int64_t ms = 0, bool end = false) {
    std::uint8_t b = static_cast<std::uint8_t>(seq);
    jb.push(seq, end ? proto::flag_end : 0, std::span(&b, 1), ms);
}

void push_end_empty(JitterBuffer& jb, std::uint16_t seq, std::int64_t ms = 0) {
    jb.push(seq, proto::flag_end, {}, ms);
}

// What pop() gives, as text: "7" for frame 7, "c" for concealment, "-" for nothing.
std::string pops(JitterBuffer& jb, int n) {
    std::string out;
    for (int i = 0; i < n; i++) {
        auto o = jb.pop();
        if (!out.empty()) out += ' ';
        if (o.kind == Kind::frame) out += std::to_string(o.seq);
        else if (o.kind == Kind::conceal) out += 'c';
        else out += '-';
    }
    return out;
}

}   // namespace

TEST_CASE("jitter: waits for the target, then plays in order") {
    JitterBuffer jb;
    CHECK(jb.target() == 3);
    CHECK(pops(jb, 1) == "-");
    push(jb, 10);
    push(jb, 11);
    CHECK(pops(jb, 1) == "-");   // 2 of 3
    push(jb, 12);
    auto first = jb.pop();
    CHECK(first.kind == Kind::frame);
    CHECK(first.seq == 10);
    CHECK(first.new_talk);       // the decoder starts fresh
    CHECK(first.opus.size() == 1);
    CHECK(first.opus[0] == 10);
    CHECK(pops(jb, 2) == "11 12");
}

TEST_CASE("jitter: reordered frames come out in order") {
    JitterBuffer jb;
    for (std::uint16_t s : {5, 7, 6, 9, 8}) push(jb, s);
    CHECK(pops(jb, 5) == "5 6 7 8 9");
}

TEST_CASE("jitter: a frame older than the first one, before playing starts") {
    JitterBuffer jb;
    push(jb, 21);
    push(jb, 20);   // arrived late but nothing played yet: the talk starts at 20
    push(jb, 22);
    CHECK(pops(jb, 3) == "20 21 22");
}

TEST_CASE("jitter: a lost frame is concealed, a late one dropped") {
    JitterBuffer jb;
    for (std::uint16_t s : {1, 2, 3, 5, 6}) push(jb, s);
    CHECK(pops(jb, 3) == "1 2 3");
    CHECK(pops(jb, 1) == "c");   // 4 is missing, 5 is already here
    push(jb, 4);                 // too late now
    CHECK(jb.stats().late == 1);
    CHECK(pops(jb, 2) == "5 6");
    CHECK(jb.stats().concealed == 1);
}

TEST_CASE("jitter: END plays what is buffered, then stops without concealment") {
    JitterBuffer jb;
    push(jb, 1);
    push(jb, 2);
    push(jb, 4, 0, true);   // END; 3 is lost
    // END is here, so playing starts before the target is reached.
    CHECK(pops(jb, 1) == "1");
    CHECK(pops(jb, 1) == "2");
    CHECK(pops(jb, 1) == "4");   // the hole (3) is skipped, not concealed
    CHECK(pops(jb, 3) == "- - -");
    CHECK_FALSE(jb.active());
    CHECK(jb.stats().concealed == 0);
    CHECK(jb.stats().ends == 1);
}

TEST_CASE("jitter: a short talk (shorter than the target) is flushed by END") {
    JitterBuffer jb;
    push(jb, 100);
    push_end_empty(jb, 101);
    CHECK(pops(jb, 3) == "100 101 -");
    CHECK(jb.stats().ends == 1);
}

TEST_CASE("jitter: frame_seq wraps from 65535 to 0") {
    JitterBuffer jb;
    for (std::uint16_t s : {65534, 0, 65535, 1, 2}) push(jb, s);
    CHECK(pops(jb, 5) == "65534 65535 0 1 2");
    CHECK(jb.stats().late == 0);
    CHECK(jb.stats().concealed == 0);
}

TEST_CASE("jitter: loss across the wrap is concealed") {
    JitterBuffer jb;
    for (std::uint16_t s : {65533, 65534, 65535, 1}) push(jb, s);
    CHECK(pops(jb, 5) == "65533 65534 65535 c 1");
}

TEST_CASE("jitter: no END (lost), the talk stops after a few concealments") {
    JitterBuffer jb;
    for (std::uint16_t s : {1, 2, 3}) push(jb, s);
    CHECK(pops(jb, 3) == "1 2 3");
    std::string tail = pops(jb, JitterBuffer::max_conceal + 2);
    CHECK(tail == "c c c c c - -");
    CHECK_FALSE(jb.active());
    CHECK(jb.stats().lost_ends == 1);
    // The buffer ran dry in that talk, so the next one waits one frame longer.
    CHECK(jb.target() == 4);
    // The speaker continues later: it is a new talk, played normally.
    for (std::uint16_t s : {4, 5, 6, 7}) push(jb, s, 5000);
    CHECK(pops(jb, 4) == "4 5 6 7");
}

TEST_CASE("jitter: a restarted speaker is not confused by an old frame_seq") {
    JitterBuffer jb;
    for (std::uint16_t s : {40000, 40001}) push(jb, s, 0);
    push(jb, 40002, 0, true);
    CHECK(pops(jb, 3) == "40000 40001 40002");

    SUBCASE("stragglers of the ended talk are dropped") {
        push(jb, 40001, 100);
        CHECK(jb.stats().stale == 1);
        CHECK_FALSE(jb.active());
    }
    SUBCASE("much later, any frame_seq starts a new talk (the app restarted at 7)") {
        for (std::uint16_t s : {7, 8, 9}) push(jb, s, 3000);
        CHECK(pops(jb, 3) == "7 8 9");
    }
    SUBCASE("a jump while playing restarts with the new numbers") {
        for (std::uint16_t s : {50, 51, 52}) push(jb, s, 3000);
        CHECK(pops(jb, 1) == "50");
        for (std::uint16_t s : {9000, 9001, 9002}) push(jb, s, 3020);
        CHECK(pops(jb, 3) == "9000 9001 9002");
        CHECK(jb.stats().lost_ends == 1);
    }
}

TEST_CASE("jitter: an underrun waits for the late frame and refills, nothing is skipped") {
    JitterBuffer jb;
    for (std::uint16_t s : {1, 2, 3}) push(jb, s);
    CHECK(pops(jb, 3) == "1 2 3");
    CHECK(pops(jb, 1) == "c");   // 4 is not here yet: conceal, but keep waiting for 4
    push(jb, 4);
    CHECK(jb.stats().late == 0);   // not dropped as late
    CHECK(pops(jb, 1) == "c");     // refilling: 1 of 3 frames
    push(jb, 5);
    push(jb, 6);
    CHECK(pops(jb, 3) == "4 5 6");
    CHECK(jb.stats().late == 0);
    CHECK(jb.stats().played == 6);
}

TEST_CASE("jitter: duplicates are played once") {
    JitterBuffer jb;
    for (std::uint16_t s : {1, 1, 2, 2, 3}) push(jb, s);
    CHECK(pops(jb, 4) == "1 2 3 c");
}

TEST_CASE("jitter: a burst after a stall is cut back to the target") {
    JitterBuffer jb;
    for (std::uint16_t s = 0; s < 3; s++) push(jb, s);
    CHECK(pops(jb, 1) == "0");
    for (std::uint16_t s = 3; s < 12; s++) push(jb, s);   // 11 buffered: far above 3
    auto o = jb.pop();
    CHECK(o.kind == Kind::frame);
    CHECK(o.seq > 1);
    CHECK(jb.buffered() <= static_cast<std::size_t>(jb.target()));
    CHECK(jb.stats().skipped > 0);
}

TEST_CASE("jitter: the target delay adapts between talks, within 2 and 6") {
    JitterBuffer jb;
    std::uint16_t seq = 0;
    std::int64_t ms = 0;
    auto late_talk = [&] {
        // Enough frames to start playing, then one (a+k) comes after its turn.
        int k = jb.target();
        std::uint16_t a = seq;
        for (int i = 0; i < k; i++) push(jb, static_cast<std::uint16_t>(a + i), ms);
        push(jb, static_cast<std::uint16_t>(a + k + 1), ms);
        for (int i = 0; i <= k; i++) jb.pop();   // k frames, then concealment for a+k
        push(jb, static_cast<std::uint16_t>(a + k), ms);   // late
        push_end_empty(jb, static_cast<std::uint16_t>(a + k + 2), ms);
        for (int i = 0; i < 3; i++) jb.pop();
        seq = static_cast<std::uint16_t>(a + k + 3);
        ms += 5000;
    };
    auto calm_talk = [&] {
        // 60 frames, each arriving well ahead of its turn.
        for (int i = 0; i < jb.target() + 2; i++) push(jb, seq++, ms);
        for (int i = 0; i < 60; i++) {
            jb.pop();
            push(jb, seq++, ms);
        }
        push_end_empty(jb, seq++, ms);
        for (int i = 0; i < 20; i++) jb.pop();
        ms += 5000;
    };

    late_talk();
    CHECK(jb.target() == 4);
    for (int i = 0; i < 5; i++) late_talk();
    CHECK(jb.target() == JitterBuffer::max_target);   // capped at 6 (120 ms)
    calm_talk();
    CHECK(jb.target() == 5);
    for (int i = 0; i < 6; i++) calm_talk();
    CHECK(jb.target() == JitterBuffer::min_target);   // floor at 2 (40 ms)
}

TEST_CASE("jitter: junk does not break it") {
    JitterBuffer jb;
    std::vector<std::uint8_t> huge(audio::max_opus_bytes + 1, 1);
    jb.push(1, 0, huge, 0);   // too big for a slot: ignored
    CHECK_FALSE(jb.active());
    jb.reset();
    CHECK(pops(jb, 2) == "- -");
}
