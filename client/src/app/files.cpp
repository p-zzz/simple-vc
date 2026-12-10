#include "app/files.hpp"

#include <cstdlib>
#include <fstream>
#include <sstream>
#include <system_error>

#include <sodium.h>

#ifndef _WIN32
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

#include "proto/name.hpp"

namespace fs = std::filesystem;

namespace app {

namespace {

#ifndef _WIN32
const char* env(const char* name) {
    const char* v = std::getenv(name);
    return (v != nullptr && *v != '\0') ? v : nullptr;
}
#endif

// Writes data to path; the file is created with mode 0600 on Linux, so the
// private key is never readable by others, not even for a moment.
bool write_private_file(const fs::path& path, const std::string& data, std::string& error) {
#ifdef _WIN32
    // %APPDATA% is private to the user by default on Windows.
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f << data;
    f.close();
    if (!f) {
        error = "cannot write " + path.string();
        return false;
    }
    return true;
#else
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        error = "cannot write " + path.string();
        return false;
    }
    bool ok = ::write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size());
    ok = (::fsync(fd) == 0) && ok;
    ok = (::close(fd) == 0) && ok;
    if (!ok) error = "cannot write " + path.string();
    return ok;
#endif
}

// Write to a temporary file, then rename over the real one.
bool replace_file(const fs::path& path, const std::string& data, std::string& error) {
    fs::path tmp = path;
    tmp += ".tmp";
    if (!write_private_file(tmp, data, error)) return false;
    std::error_code ec;
    fs::rename(tmp, path, ec);
    if (ec) {
        error = "cannot replace " + path.string() + ": " + ec.message();
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

bool ensure_dir(const fs::path& dir, std::string& error) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) {
        error = "cannot create " + dir.string() + ": " + ec.message();
        return false;
    }
    return true;
}

}   // namespace

fs::path default_config_dir() {
#ifdef _WIN32
    // The wide-character version: a user name with letters outside the
    // local code page (é, ł, 中) must still give the right path.
    const wchar_t* a = _wgetenv(L"APPDATA");
    if (a != nullptr && *a != L'\0') return fs::path(a) / "svc";
#else
    if (const char* x = env("XDG_CONFIG_HOME")) return fs::path(x) / "svc";
    if (const char* h = env("HOME")) return fs::path(h) / ".config" / "svc";
#endif
    return {};
}

bool write_text_file(const fs::path& dir, const std::string& filename, const std::string& data, std::string& error) {
    if (!ensure_dir(dir, error)) return false;
    return replace_file(dir / filename, data, error);
}

std::string to_hex(noise::View bytes) {
    std::string out(bytes.size() * 2 + 1, '\0');
    sodium_bin2hex(out.data(), out.size(), bytes.data(), bytes.size());
    out.pop_back();
    return out;
}

std::optional<noise::Key> key_from_hex(std::string_view s) {
    if (s.size() != 2 * noise::key_len) return std::nullopt;
    noise::Key k;
    std::size_t len = 0;
    if (sodium_hex2bin(k.data(), k.size(), s.data(), s.size(), nullptr, &len, nullptr) != 0 || len != k.size()) {
        return std::nullopt;
    }
    return k;
}

std::optional<noise::Keypair> load_or_create_identity(const fs::path& dir, std::string& error) {
    if (dir.empty()) {
        error = "no config directory (set XDG_CONFIG_HOME or HOME)";
        return std::nullopt;
    }
    fs::path path = dir / "identity";
    std::error_code ec;
    if (fs::exists(path, ec)) {
        std::ifstream f(path);
        std::string line;
        std::getline(f, line);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        auto priv = key_from_hex(line);
        if (!priv) {
            // Never replace a key file we cannot read: the person would lose
            // their enrollment on every server.
            error = path.string() + ": expected 64 hex characters (the file was not changed)";
            return std::nullopt;
        }
        auto kp = noise::Keypair::from_private(*priv);
        sodium_memzero(priv->data(), priv->size());
        return kp;
    }

    if (!ensure_dir(dir, error)) return std::nullopt;
    auto kp = noise::Keypair::generate();
    std::string text = to_hex(kp.priv) + "\n";
    bool ok = write_private_file(path, text, error);
    sodium_memzero(text.data(), text.size());
    if (!ok) return std::nullopt;
    return kp;
}

std::string server_id(const std::string& host, std::uint16_t port) {
    std::string h = host;
    if (h.find(':') != std::string::npos && h.front() != '[') h = "[" + h + "]";
    return h + ":" + std::to_string(port);
}

bool ServerList::load(const fs::path& dir, std::string& error) {
    servers_.clear();
    std::ifstream f(dir / "servers");
    if (!f) return true;   // no file yet: nothing known

    std::string line;
    int line_no = 0;
    while (std::getline(f, line)) {
        line_no++;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;

        // host:port SP key SP name...
        auto sp1 = line.find(' ');
        auto sp2 = sp1 == std::string::npos ? sp1 : line.find(' ', sp1 + 1);
        std::optional<noise::Key> key;
        std::string name;
        if (sp2 != std::string::npos) {
            key  = key_from_hex(std::string_view(line).substr(sp1 + 1, sp2 - sp1 - 1));
            name = line.substr(sp2 + 1);
        }
        if (!key || proto::check_name(name) != proto::NameError::ok) {
            error += "servers line " + std::to_string(line_no) + " cannot be read; ";
            continue;
        }
        servers_[line.substr(0, sp1)] = KnownServer{*key, name};
    }
    return true;
}

bool ServerList::save(const fs::path& dir, std::string& error) const {
    std::ostringstream out;
    out << "# simple-vc: servers this client enrolled on. host:port server-key name\n";
    for (const auto& [id, s] : servers_) out << id << ' ' << to_hex(s.key) << ' ' << s.name << '\n';
    return write_text_file(dir, "servers", out.str(), error);
}

const KnownServer* ServerList::find(const std::string& server) const {
    auto it = servers_.find(server);
    return it == servers_.end() ? nullptr : &it->second;
}

void ServerList::set(const std::string& server, const KnownServer& known) { servers_[server] = known; }

void ServerList::forget(const std::string& server) { servers_.erase(server); }

}   // namespace app
