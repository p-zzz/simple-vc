// The one place where miniaudio's implementation is compiled. It is built
// as its own library without our warning flags: it is vendored code.
#define MINIAUDIO_IMPLEMENTATION
#include "audio/miniaudio_config.hpp"
