cmake_minimum_required(VERSION 3.10)
project(vire C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include_directories(include)

set(VIRE_SOURCES
    src/vire.c
    src/core/identity.c
    src/core/crypto.c
    src/core/config.c
    src/network/node.c
    src/network/handshake.c
)

find_library(QUICHE_LIB quiche)
find_library(UV_LIB uv)
find_library(SODIUM_LIB sodium)
find_library(BLAKE3_LIB blake3)

add_library(vire STATIC ${VIRE_SOURCES})

target_include_directories(vire PUBLIC include)

target_link_libraries(vire PRIVATE
    ${QUICHE_LIB}
    ${UV_LIB}
    ${SODIUM_LIB}
    ${BLAKE3_LIB}
)

add_executable(simple_node examples/simple_node.c)
target_link_libraries(simple_node PRIVATE vire)
