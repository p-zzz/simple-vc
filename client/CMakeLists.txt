cmake_minimum_required(VERSION 3.20)
project(simple_vc_client LANGUAGES CXX)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SVC_SANITIZE "Build with AddressSanitizer and UBSan (Linux only)" ON)

# warning and sanitizer flags, used by every target below.
add_library(svc_flags INTERFACE)
if(MSVC)
  target_compile_options(svc_flags INTERFACE /W4 /permissive-)
else()
  target_compile_options(svc_flags INTERFACE -Wall -Wextra -Wpedantic)
endif()
if(SVC_SANITIZE AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_options(svc_flags INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(svc_flags INTERFACE -fsanitize=address,undefined)
endif()

# Packet code
add_library(proto STATIC src/proto/proto.cpp src/proto/header.cpp src/proto/voice.cpp src/proto/ping.cpp src/proto/bye.cpp src/proto/roster.cpp)
target_include_directories(proto PUBLIC src)
target_link_libraries(proto PUBLIC svc_flags)

enable_testing()
add_executable(proto_tests tests/main.cpp tests/vectors_test.cpp)
target_include_directories(proto_tests PRIVATE third_party/doctest)
target_link_libraries(proto_tests PRIVATE proto)
target_compile_definitions(proto_tests PRIVATE
  VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/../docs/vectors.txt")
add_test(NAME proto_tests COMMAND proto_tests)
