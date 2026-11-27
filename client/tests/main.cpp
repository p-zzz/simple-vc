#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN

#include <doctest.h>
#include "proto/proto.hpp"

TEST_CASE("max datagram") { CHECK(proto::max_datagram == 1200); }
