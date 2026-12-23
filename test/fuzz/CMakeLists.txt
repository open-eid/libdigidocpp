# SPDX-FileCopyrightText: Estonian Information System Authority
# SPDX-License-Identifier: LGPL-2.1-or-later

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang" OR CMAKE_CXX_COMPILER_ID STREQUAL "AppleClang")
    message(FATAL_ERROR "BUILD_FUZZERS requires LLVM Clang with libFuzzer; Apple Clang does not ship it")
endif()

foreach(target ZipSerializeFuzzer ZipSerializeDiffFuzzer)
    add_executable(${target} ${target}.cpp ../../src/util/ZipSerialize.cpp)
    target_compile_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined)
    target_link_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(${target} digidocpp digidocpp_tsl ZLIB::ZLIB)
    add_test(NAME ${target}Corpus
        COMMAND ${target} -runs=0 -timeout=10 ${CMAKE_CURRENT_SOURCE_DIR}/corpus
        WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
    )
endforeach()
