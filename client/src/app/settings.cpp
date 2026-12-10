#include "app/settings.hpp"

#include <algorithm>
#include <charconv>
#include <fstream>
#include <sstream>

#include "app/files.hpp"
#include "audio/mixer.hpp"

namespace app {

namespace {

std::string trim(std::string s) {
    auto not_space = [](unsigned char c) { return c != ' ' && c != '\t' && c != '\r'; };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
    s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
    return s;
}

template <typename T>
bool number(const std::string& s, T& out) {
    auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
    return ec == std::errc() && p == s.data() + s.size();
}

// "-6.0 0 Some Name" -> volume and name
bool parse_volume(const std::string& v, std::string& name, Volume& vol) {
    auto sp1 = v.find(' ');
    auto sp2 = sp1 == std::string::npos ? sp1 : v.find(' ', sp1 + 1);
    if (sp2 == std::string::npos) return false;
    float db = 0;
    int muted = 0;
    if (!number(v.substr(0, sp1), db) || !number(v.substr(sp1 + 1, sp2 - sp1 - 1), muted)) return false;
    name = v.substr(sp2 + 1);
    if (name.empty()) return false;
    vol.db = std::clamp(db, audio::min_gain_db, audio::max_gain_db);
    vol.muted = muted != 0;
    return true;
}

}   // namespace

Settings Settings::load(const std::filesystem::path& dir, std::string& warning) {
    Settings s;
    std::ifstream f(dir / "settings");
    if (!f) return s;
    std::string line;
    int line_no = 0;
    while (std::getline(f, line)) {
        line_no++;
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        auto eq = line.find('=');
        bool ok = eq != std::string::npos;
        if (ok) {
            std::string key = trim(line.substr(0, eq));
            std::string value = trim(line.substr(eq + 1));
            if (key == "host") s.host = value;
            else if (key == "port") ok = number(value, s.port);
            else if (key == "name") s.name = value;
            else if (key == "threshold_db") ok = number(value, s.threshold_db);
            else if (key == "volume") {
                std::string name;
                Volume v;
                ok = parse_volume(value, name, v);
                if (ok) s.volumes[name] = v;
            } else ok = false;
        }
        if (!ok) warning += "settings line " + std::to_string(line_no) + " ignored; ";
    }
    s.threshold_db = std::clamp(s.threshold_db, -80.0f, 0.0f);
    return s;
}

bool Settings::save(const std::filesystem::path& dir, std::string& error) const {
    std::ostringstream out;
    out << "# simple-vc settings. The password is never stored.\n";
    out << "host = " << host << "\n";
    out << "port = " << port << "\n";
    out << "name = " << name << "\n";
    out << "threshold_db = " << threshold_db << "\n";
    for (const auto& [n, v] : volumes) {
        // Only what differs from the default is worth keeping.
        if (v.db == 0.0f && !v.muted) continue;
        out << "volume = " << v.db << ' ' << (v.muted ? 1 : 0) << ' ' << n << "\n";
    }
    return write_text_file(dir, "settings", out.str(), error);
}

}   // namespace app
