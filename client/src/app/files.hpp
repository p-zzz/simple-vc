#pragma once
// Where the client keeps its files, and the two files of phase 1:
//
//   identity  our X25519 private key, 64 hex characters. Made on first use,
//             mode 0600 on Linux. The same key is used for every server.
//   servers   one line per server we enrolled on:
//               host:port <server key, 64 hex> <our enrolled name>
//             The name is the rest of the line (it may contain spaces).
//
// The password is never written anywhere.

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>

#include "crypto/noise.hpp"

namespace app {

// $XDG_CONFIG_HOME/svc or ~/.config/svc on Linux, %APPDATA%\svc on Windows.
// Empty path if none of those variables is set.
std::filesystem::path default_config_dir();

// Loads the identity from dir/identity, or makes a new one and saves it.
// Creates dir if needed. Empty optional and error set on failure (also when
// the file exists but cannot be read: we never overwrite a key silently).
std::optional<noise::Keypair> load_or_create_identity(const std::filesystem::path& dir, std::string& error);

struct KnownServer {
    noise::Key key{};
    std::string name;
};

// "host:port" -> what we know about it. A host with ':' (IPv6) is written
// in brackets: "[::1]:24682".
class ServerList {
public:
    // Missing file: empty list, no error. Lines that cannot be read are
    // skipped and reported in error, but the rest is kept.
    bool load(const std::filesystem::path& dir, std::string& error);
    // Writes the whole file (to a temporary file first, then renamed, so a
    // crash never leaves half a file).
    bool save(const std::filesystem::path& dir, std::string& error) const;

    const KnownServer* find(const std::string& server) const;
    void set(const std::string& server, const KnownServer& known);
    void forget(const std::string& server);

private:
    std::map<std::string, KnownServer> servers_;
};

// Writes dir/filename (creating dir if needed) through a temporary file and
// a rename, so a crash never leaves half a file. Mode 0600 on Linux.
bool write_text_file(const std::filesystem::path& dir, const std::string& filename, const std::string& data,
                     std::string& error);

// The key used in the servers file.
std::string server_id(const std::string& host, std::uint16_t port);

std::string to_hex(noise::View bytes);
// Empty optional unless s is exactly 64 hex characters.
std::optional<noise::Key> key_from_hex(std::string_view s);

}   // namespace app
