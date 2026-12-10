#pragma once
// Display name rules, the same as the server's (server/internal/store ValidName):
// 1 to 32 bytes of UTF-8, no control characters, no white space at either end.
// The server drops a FINISH with a bad name only after the slow password step,
// and some bad names are dropped silently, so the client checks first.

#include <string_view>

namespace proto {

enum class NameError { ok, empty, too_long, not_utf8, control_char, edge_space };

NameError check_name(std::string_view name);
const char* name_error_text(NameError e);

}   // namespace proto
