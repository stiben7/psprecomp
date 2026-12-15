
cmake_minimum_required(VERSION 3.16)
project(psprecomp C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W3)
    add_compile_options(/bigobj)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
else()
    add_compile_options(-Wall -Wextra -Wno-unused-parameter)
endif()

add_library(psprecomp_crypto STATIC
    tools/allegrexrecomp/crypto/aes.c
    tools/allegrexrecomp/crypto/sha1.c
)
target_include_directories(psprecomp_crypto PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/tools/allegrexrecomp)

add_library(psprecomp STATIC
    src/cpu.c
    src/mem.c
    src/dispatch.c
    src/ctors.c
    src/render.c
    src/vfpu.c
    src/hle/hle.c
    src/hle/sysmem.c
    src/hle/threadman.c
    src/hle/display.c
    src/hle/ge.c
    src/hle/gpu.c
    src/hle/ge_vertex.c
    src/hle/sascore.c
    src/hle/iofilemgr.c
    src/hle/misc.c
    src/hle/system.c
    src/hle/modules.c
    src/hle/atrac.c
    src/hle/mpeg.c
    src/hle/utility.c
    src/hle/chnnlsv.c
    src/hle/savecrypt.c
    src/hle/font.c
    src/hle/offline.c
    src/hle/adhoc.c
)

target_include_directories(psprecomp PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(psprecomp PUBLIC psprecomp_crypto)

add_subdirectory(tools/allegrexrecomp)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    enable_testing()
    add_subdirectory(tests)
endif()
