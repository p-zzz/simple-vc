// Identity and servers files, in a temporary directory (never the real one).

#include <doctest.h>

#include <filesystem>
#include <fstream>
#include <random>

#ifndef _WIN32
#  include <sys/stat.h>
#endif

#include "app/files.hpp"

namespace fs = std::filesystem;

namespace {

struct TempDir {
    fs::path path;
    TempDir() {
        std::random_device rd;
        path = fs::temp_directory_path() / ("svc-test-" + std::to_string(rd()));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

}   // namespace

TEST_CASE("identity: made once, then the same") {
    TempDir dir;
    fs::path cfg = dir.path / "sub" / "svc";   // directory does not exist yet
    std::string err;
    auto a = app::load_or_create_identity(cfg, err);
    REQUIRE(a);
    auto b = app::load_or_create_identity(cfg, err);
    REQUIRE(b);
    CHECK(a->priv == b->priv);
    CHECK(a->pub == b->pub);
#ifndef _WIN32
    struct stat st{};
    REQUIRE(::stat((cfg / "identity").c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
#endif
}

TEST_CASE("identity: a broken file is never replaced") {
    TempDir dir;
    std::ofstream(dir.path / "identity") << "not a key\n";
    std::string err;
    CHECK_FALSE(app::load_or_create_identity(dir.path, err));
    CHECK_FALSE(err.empty());
    std::ifstream f(dir.path / "identity");
    std::string line;
    std::getline(f, line);
    CHECK(line == "not a key");
}

TEST_CASE("servers: save, load, forget") {
    TempDir dir;
    app::ServerList list;
    std::string err;
    REQUIRE(list.load(dir.path, err));   // no file: empty
    CHECK(list.find("a:1") == nullptr);

    noise::Key k{};
    k[0] = 0xAB;
    list.set(app::server_id("example.org", 24682), {k, "Zoë with spaces"});
    list.set(app::server_id("::1", 5), {k, "v6"});
    REQUIRE(list.save(dir.path, err));

    app::ServerList again;
    REQUIRE(again.load(dir.path, err));
    CHECK(err.empty());
    auto* s = again.find("example.org:24682");
    REQUIRE(s);
    CHECK(s->key == k);
    CHECK(s->name == "Zoë with spaces");
    REQUIRE(again.find("[::1]:5"));

    again.forget("example.org:24682");
    REQUIRE(again.save(dir.path, err));
    app::ServerList third;
    REQUIRE(third.load(dir.path, err));
    CHECK(third.find("example.org:24682") == nullptr);
    CHECK(third.find("[::1]:5") != nullptr);
}

TEST_CASE("servers: bad lines are skipped, not fatal") {
    TempDir dir;
    std::ofstream(dir.path / "servers") << "# comment\n"
                                        << "a:1 zz name\n"
                                        << "b:2 " << std::string(64, '0') << " ok name\n"
                                        << "c:3\n";
    app::ServerList list;
    std::string err;
    REQUIRE(list.load(dir.path, err));
    CHECK_FALSE(err.empty());
    CHECK(list.find("a:1") == nullptr);
    REQUIRE(list.find("b:2"));
    CHECK(list.find("b:2")->name == "ok name");
}

TEST_CASE("hex helpers") {
    CHECK(app::to_hex(std::vector<std::uint8_t>{0x00, 0xff}) == "00ff");
    CHECK_FALSE(app::key_from_hex("00"));
    CHECK_FALSE(app::key_from_hex(std::string(64, 'g')));
    CHECK(app::key_from_hex(std::string(64, 'a')));
}
