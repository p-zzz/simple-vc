cmake_minimum_required(VERSION 3.20)
project(simple_vc_client LANGUAGES CXX)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Without a build type, build what you would give to people: Release.
# (Debug, with the sanitizers, is for development and the tests.)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Debug, Release, RelWithDebInfo or MinSizeRel" FORCE)
endif()

option(SVC_SANITIZE "AddressSanitizer and UBSan in Debug builds (Linux only)" ON)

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
# Debug builds only: the sanitizers slow everything down and AddressSanitizer
# keeps freed memory in quarantine (the process grows by hundreds of MB),
# which is right for finding bugs and wrong for the app people use.
if(SVC_SANITIZE AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_options(svc_flags INTERFACE
    "$<$<CONFIG:Debug>:-fsanitize=address$<COMMA>undefined;-fno-omit-frame-pointer>")
  target_link_options(svc_flags INTERFACE "$<$<CONFIG:Debug>:-fsanitize=address$<COMMA>undefined>")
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

# ---- the app: Dear ImGui on GLFW and OpenGL 3 -------------------------------
option(SVC_BUILD_APP "Build the simple-vc app (needs GLFW's build dependencies)" ON)
if(SVC_BUILD_APP)
  # GLFW from its release tarball, pinned by hash; built statically, so the
  # app needs no libglfw on the machines it runs on. On Linux it builds
  # both X11 and Wayland support (it needs their development packages).
  include(FetchContent)
  set(GLFW_BUILD_DOCS OFF CACHE BOOL "" FORCE)
  set(GLFW_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(GLFW_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
  set(GLFW_INSTALL OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(glfw
    URL https://github.com/glfw/glfw/archive/refs/tags/3.5.1.tar.gz
    URL_HASH SHA256=5234f4f29473e9a06bc7847d8371858dd135d38466eeeaa652fdc9f8f9ff0c20
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  FetchContent_MakeAvailable(glfw)

  # Dear ImGui (vendored), with its GLFW and OpenGL 3 backends. The OpenGL 3
  # backend loads the GL functions itself, so nothing links libGL.
  add_library(imgui STATIC
    third_party/imgui/imgui.cpp third_party/imgui/imgui_draw.cpp
    third_party/imgui/imgui_tables.cpp third_party/imgui/imgui_widgets.cpp
    third_party/imgui/backends/imgui_impl_glfw.cpp third_party/imgui/backends/imgui_impl_opengl3.cpp)
  target_include_directories(imgui PUBLIC third_party/imgui third_party/imgui/backends)
  # GLFW_INCLUDE_NONE: glfw3.h must not include the system <GL/gl.h>. Nothing
  # here needs it (ImGui's backend has its own loader), and build machines
  # without OpenGL development headers (CI containers) do not have it.
  target_compile_definitions(imgui PUBLIC IMGUI_DISABLE_DEMO_WINDOWS GLFW_INCLUDE_NONE)
  target_link_libraries(imgui PUBLIC glfw ${CMAKE_DL_LIBS})

  # WIN32: a GUI application on Windows (no console window). It keeps main()
  # as its entry point instead of WinMain.
  add_executable(simple-vc WIN32
    src/main.cpp src/ui/screens.cpp src/ui/fonts.cpp src/app/client.cpp src/app/settings.cpp)
  target_link_libraries(simple-vc PRIVATE svc_core svc_audio imgui)
  if(MSVC)
    target_link_options(simple-vc PRIVATE /ENTRY:mainCRTStartup)
  endif()
endif()

# ---- tests -----------------------------------------------------------------
enable_testing()
add_executable(svc_tests
  tests/main.cpp tests/vectors_test.cpp tests/handshake_packets_test.cpp
  tests/crypto_test.cpp tests/session_test.cpp tests/handshake_test.cpp tests/files_test.cpp
  tests/jitter_test.cpp tests/audio_test.cpp tests/settings_test.cpp src/app/settings.cpp)
target_include_directories(svc_tests PRIVATE third_party/doctest)
target_link_libraries(svc_tests PRIVATE svc_core svc_audio)
target_compile_definitions(svc_tests PRIVATE
  VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/../docs/vectors.txt"
  CRYPTO_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/crypto_vectors.txt")
add_test(NAME svc_tests COMMAND svc_tests)
