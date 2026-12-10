#pragma once
// Helpers shared by the tests.

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include <sodium.h>

#include "crypto/noise.hpp"

namespace testutil {

inline std::vector<std::uint8_t> unhex(const std::string& s) {
    std::vector<std::uint8_t> out(s.size() / 2);
    std::size_t len = 0;
    if (sodium_hex2bin(out.data(), out.size(), s.data(), s.size(), nullptr, &len, nullptr) != 0 ||
        len != out.size()) {
        throw std::runtime_error("bad hex: " + s);
    }
    return out;
}

inline noise::Key key(const std::vector<std::uint8_t>& b) {
    if (b.size() != noise::key_len) throw std::runtime_error("not a 32-byte key");
    noise::Key k;
    std::copy(b.begin(), b.end(), k.begin());
    return k;
}

// tests/crypto_vectors.txt, made by tests/vectors_gen with the server's Go libraries.
inline const std::map<std::string, std::vector<std::uint8_t>>& crypto_vectors() {
    static const auto vectors = [] {
        std::map<std::string, std::vector<std::uint8_t>> m;
        std::ifstream f(CRYPTO_VECTORS_PATH);
        if (!f) throw std::runtime_error("cannot open " CRYPTO_VECTORS_PATH);
        std::string line;
        while (std::getline(f, line)) {
            if (line.empty() || line[0] == '#') continue;
            auto eq = line.find(" = ");
            if (eq == std::string::npos) continue;
            m[line.substr(0, eq)] = unhex(line.substr(eq + 3));
        }
        return m;
    }();
    return vectors;
}

inline const std::vector<std::uint8_t>& vec(const std::string& name) {
    auto it = crypto_vectors().find(name);
    if (it == crypto_vectors().end()) throw std::runtime_error("no vector " + name);
    return it->second;
}

}   // namespace testutil
