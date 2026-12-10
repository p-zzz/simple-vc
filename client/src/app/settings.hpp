#pragma once
// The app's settings, in the file "settings" next to "identity" and
// "servers". Plain text, one setting per line, so it can be read and fixed
// by hand:
//
//   host = example.org
//   port = 24682
//   name = alice
//   threshold_db = -45
//   volume = -6.0 0 Bob        (dB, muted 0/1, then the name: the rest of the line)
//
// Per-person volumes are kept by name (brief 3.2), so they come back when
// that name appears again, also after a reconnect gives them a new id.
// The password is never written here, or anywhere.

#include <cstdint>
#include <filesystem>
#include <map>
#include <string>

namespace app {

struct Volume {
    float db = 0.0f;     // -30 .. +12
    bool muted = false;
};

struct Settings {
    std::string host;
    std::uint16_t port = 24682;
    std::string name;
    float threshold_db = -45.0f;
    std::map<std::string, Volume> volumes;   // by display name

    // A missing file gives the defaults. Lines that cannot be read are
    // skipped (and listed in warning); the rest is used.
    static Settings load(const std::filesystem::path& dir, std::string& warning);
    bool save(const std::filesystem::path& dir, std::string& error) const;
};

}   // namespace app
