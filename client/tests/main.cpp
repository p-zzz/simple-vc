#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest.h>

#include <sodium.h>

#include "proto/proto.hpp"

int main(int argc, char** argv) {
    // libsodium must be initialised once before any crypto call.
    if (sodium_init() < 0) return 1;
    doctest::Context ctx(argc, argv);
    return ctx.run();
}

TEST_CASE("max datagram") { CHECK(proto::max_datagram == 1200); }
