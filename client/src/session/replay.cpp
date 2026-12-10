#include "session/replay.hpp"

namespace session {

bool ReplayWindow::check(std::uint64_t counter) const {
    if (!seen_) return true;
    if (counter > highest_) return true;
    std::uint64_t offset = highest_ - counter;
    if (offset >= size) return false;   // too old to tell: drop
    return (bitmap_ & (std::uint64_t{1} << offset)) == 0;
}

void ReplayWindow::accept(std::uint64_t counter) {
    if (!check(counter)) return;
    if (!seen_) {
        highest_ = counter;
        bitmap_  = 1;
        seen_    = true;
    } else if (counter > highest_) {
        std::uint64_t shift = counter - highest_;
        bitmap_  = shift >= size ? 0 : bitmap_ << shift;
        bitmap_ |= 1;
        highest_ = counter;
    } else {
        bitmap_ |= std::uint64_t{1} << (highest_ - counter);
    }
}

}   // namespace session
