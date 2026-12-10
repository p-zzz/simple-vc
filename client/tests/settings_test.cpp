// The settings file: volumes by name (with spaces and accents), defaults,
// bad lines, and that no password can end up in it.

#include <doctest.h>

#include <filesystem>
#include <fstream>
#include <random>
#include <string>

#include "app/settings.hpp"

namespace fs = std::filesystem;

namespace {

struct TempDir {
    fs::path path;
    TempDir() {
        std::random_device rd;
        path = fs::temp_directory_path() / ("svc-settings-" + std::to_string(rd()));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

std::string read_all(const fs::path& p) {
    std::ifstream f(p);
    return std::string(std::istreambuf_iterator<char>(f), {});
}

}   // namespace

TEST_CASE("settings: defaults when there is no file") {
    TempDir d;
    std::string warning;
    auto s = app::Settings::load(d.path, warning);
    CHECK(warning.empty());
    CHECK(s.port == 24682);
    CHECK(s.threshold_db == -45.0f);
    CHECK(s.volumes.empty());
}

TEST_CASE("settings: save and load, volumes by name") {
    TempDir d;
    app::Settings s;
    s.host = "voice.example.org";
    s.port = 5000;
    s.name = "Zoë";
    s.threshold_db = -38.5f;
    s.volumes["Bob the Builder"] = {-6.5f, false};
    s.volumes["日本"] = {3.0f, true};
    s.volumes["plain"] = {0.0f, false};   // the default: not written
    std::string err;
    REQUIRE(s.save(d.path, err));

    std::string text = read_all(d.path / "settings");
    CHECK(text.find("\npassword") == std::string::npos);   // no password setting, ever
    CHECK(text.find("plain") == std::string::npos);

    std::string warning;
    auto l = app::Settings::load(d.path, warning);
    CHECK(warning.empty());
    CHECK(l.host == "voice.example.org");
    CHECK(l.port == 5000);
    CHECK(l.name == "Zoë");
    CHECK(l.threshold_db == doctest::Approx(-38.5));
    REQUIRE(l.volumes.count("Bob the Builder") == 1);
    CHECK(l.volumes["Bob the Builder"].db == doctest::Approx(-6.5));
    CHECK_FALSE(l.volumes["Bob the Builder"].muted);
    CHECK(l.volumes["日本"].muted);
    CHECK(l.volumes.count("plain") == 0);
}

TEST_CASE("settings: bad lines are skipped, values are clamped") {
    TempDir d;
    std::ofstream(d.path / "settings") << "port = lots\n"
                                       << "nonsense\n"
                                       << "volume = loud 0 x\n"
                                       << "volume = 99 0 Too Loud\n"
                                       << "threshold_db = -500\n"
                                       << "name = kept\n";
    std::string warning;
    auto s = app::Settings::load(d.path, warning);
    CHECK_FALSE(warning.empty());
    CHECK(s.port == 24682);
    CHECK(s.name == "kept");
    CHECK(s.threshold_db == -80.0f);
    CHECK(s.volumes["Too Loud"].db == 12.0f);   // clamped to +12 dB
    CHECK(s.volumes.count("x") == 0);
}
