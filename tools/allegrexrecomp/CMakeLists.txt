
add_library(allegrex_core STATIC
    decode.c
    container.c
    analyze.c
    emit.c
)
target_link_libraries(allegrex_core PUBLIC psprecomp_crypto)

target_include_directories(allegrex_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)

add_executable(allegrexrecomp
    main.c
)

target_link_libraries(allegrexrecomp PRIVATE allegrex_core psprecomp)
