#pragma once
// miniaudio, with only what the client uses: device input and output.
// Every file that includes miniaudio.h must see the same options, so they
// live here.

#define MA_NO_DECODING
#define MA_NO_ENCODING
#define MA_NO_GENERATION
#define MA_NO_RESOURCE_MANAGER
#define MA_NO_NODE_GRAPH
#define MA_NO_ENGINE

#include <miniaudio.h>
