cmake_minimum_required(VERSION 3.20)
project(simple_vc_client LANGUAGES CXX)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SVC_SANITIZE "Build with AddressSanitizer and UBSan (Linux only)" ON)

# Windows: link the C++ runtime statically (/MT), like the x64-windows-static
# vcpkg libraries, so simple-vc.exe needs no DLLs.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# warning and sanitizer flags, used by every target below.
add_library(svc_flags INTERFACE)
if(MSVC)
  target_compile_options(svc_flags INTERFACE /W4 /permissive- /utf-8)
  # std::getenv and friends are standard C++; MSVC's "unsafe" warning is noise here.
  target_compile_definitions(svc_flags INTERFACE _CRT_SECURE_NO_WARNINGS)
else()
  target_compile_options(svc_flags INTERFACE -Wall -Wextra -Wpedantic)
endif()
if(SVC_SANITIZE AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_options(svc_flags INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(svc_flags INTERFACE -fsanitize=address,undefined)
endif()

# ---- dependencies ----------------------------------------------------------
# Linux: from the system, through pkg-config.
# Windows: from vcpkg (manifest vcpkg.json, triplet x64-windows-static).
add_library(svc_sodium INTERFACE)
add_library(svc_opus INTERFACE)
if(WIN32)
  find_package(unofficial-sodium CONFIG REQUIRED)
  target_link_libraries(svc_sodium INTERFACE unofficial-sodium::sodium)
  find_package(Opus CONFIG REQUIRED)
  target_link_libraries(svc_opus INTERFACE Opus::opus)
else()
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
  target_link_libraries(svc_sodium INTERFACE PkgConfig::SODIUM)
  pkg_check_modules(OPUS REQUIRED IMPORTED_TARGET opus)
  target_link_libraries(svc_opus INTERFACE PkgConfig::OPUS)
endif()
find_package(Threads REQUIRED)

# miniaudio (vendored, single header). Its implementation is compiled once,
# without our warning flags. It loads the system audio libraries at run time
# (ALSA, PulseAudio, PipeWire, WASAPI), so there is nothing to link but these.
add_library(miniaudio STATIC src/audio/miniaudio_impl.cpp)
target_include_directories(miniaudio PUBLIC third_party/miniaudio src)
target_link_libraries(miniaudio PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
if(NOT WIN32)
  target_link_libraries(miniaudio PUBLIC m)
endif()
if(MSVC)
  target_compile_options(miniaudio PRIVATE /w)
else()
  target_compile_options(miniaudio PRIVATE -w)
endif()

# ---- packet code (no dependencies) -----------------------------------------
add_library(proto STATIC
  src/proto/proto.cpp src/proto/header.cpp src/proto/voice.cpp src/proto/ping.cpp
  src/proto/bye.cpp src/proto/roster.cpp src/proto/handshake.cpp src/proto/name.cpp)
target_include_directories(proto PUBLIC src)
target_link_libraries(proto PUBLIC svc_flags)

# ---- everything except audio and UI: crypto, sessions, network, handshake --
add_library(svc_core STATIC
  src/crypto/noise.cpp src/crypto/auth.cpp
  src/session/replay.cpp src/session/session.cpp
  src/net/udp_socket.cpp
  src/handshake/handshake.cpp
  src/app/files.cpp src/app/connection.cpp)
target_link_libraries(svc_core PUBLIC proto svc_sodium)
if(WIN32)
  target_link_libraries(svc_core PUBLIC ws2_32)
endif()

# ---- audio: Opus, jitter buffer, mixer, voice gate, devices -------------------
add_library(svc_audio STATIC
  src/audio/opus_codec.cpp src/audio/jitter.cpp src/audio/vad.cpp src/audio/mixer.cpp
  src/audio/engine.cpp)
target_link_libraries(svc_audio PUBLIC proto svc_opus miniaudio)

# ---- headless client --------------------------------------------------------
add_executable(svc_cli tools/svc_cli.cpp)
target_link_libraries(svc_cli PRIVATE svc_core svc_audio)

# ---- tests -----------------------------------------------------------------
enable_testing()
add_executable(svc_tests
  tests/main.cpp tests/vectors_test.cpp tests/handshake_packets_test.cpp
  tests/crypto_test.cpp tests/session_test.cpp tests/handshake_test.cpp tests/files_test.cpp
  tests/jitter_test.cpp tests/audio_test.cpp)
target_include_directories(svc_tests PRIVATE third_party/doctest)
target_link_libraries(svc_tests PRIVATE svc_core svc_audio)
target_compile_definitions(svc_tests PRIVATE
  VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/../docs/vectors.txt"
  CRYPTO_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/crypto_vectors.txt")
add_test(NAME svc_tests COMMAND svc_tests)
