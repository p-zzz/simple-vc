#pragma once
// The two screens of the app, drawn with Dear ImGui:
//
//   connect screen  address, port, name, password, Connect; errors and the
//                   ways out of them ("forget the old key", "enroll again").
//   call screen     rooms with the people in them, per-person volume and
//                   mute, own mute, input level and threshold, Disconnect.
//
// Both end with the status line. Nothing here talks to the network: it reads
// app::Client's snapshot and calls its commands.

#include <array>
#include <map>
#include <string>

#include "app/client.hpp"

namespace ui {

// What the screens keep between frames.
struct ScreenState {
    std::array<char, 256> host{};
    int port = 24682;
    std::array<char, 64> name{};
    std::array<char, 256> password{};   // wiped as soon as it is no longer needed
    bool enroll_again = false;          // after not_enrolled: show name and password again
    bool loaded = false;                // fields filled from the settings once

    // Volumes being dragged: applied live, saved when the slider is let go.
    std::map<std::string, app::Volume> editing;
};

void wipe_password(ScreenState& s);

// Draws the whole window content for this frame.
void draw(app::Client& client, ScreenState& state);

}   // namespace ui
