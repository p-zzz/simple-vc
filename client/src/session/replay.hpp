#pragma once
// Replay window, protocol section 6.5: the highest counter accepted so far
// and a bitmap of the 64 before it.

#include <cstdint>

namespace session {

class ReplayWindow {
public:
    static constexpr std::uint64_t size = 64;

    // True if a packet with this counter may still be accepted. Cheap: use it
    // before decrypting to skip obvious replays.
    bool check(std::uint64_t counter) const;
    // Records the counter. Call it only after the packet decrypted, or a
    // forged packet could move the window and block real ones.
    void accept(std::uint64_t counter);

private:
    std::uint64_t highest_ = 0;
    std::uint64_t bitmap_  = 0;   // bit i set: counter highest_ - i was seen
    bool seen_ = false;           // no packet yet: then every counter is new, also 0
};

}   // namespace session
