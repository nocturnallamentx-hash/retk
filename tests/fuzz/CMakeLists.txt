# SPDX-License-Identifier: Apache-2.0

# Fuzz targets for the three input surfaces: the ELF/PE loader, the bounded
# JSON parser and the disassembly pipeline. One source per target, two build
# modes:
#
#   RETK_WITH_FUZZERS=ON   clang only. retk_core is compiled with
#                          -fsanitize=fuzzer-no-link (see the root
#                          CMakeLists) so the fuzzer sees coverage in the
#                          code it is actually probing, each target links
#                          libFuzzer (-fsanitize=fuzzer), and no ctest
#                          entry is registered; the fuzz CI job runs them
#                          with a time budget against
#                          tests/fixtures/fuzz/<target>.
#   RETK_WITH_FUZZERS=OFF  Each target gets -DRETK_FUZZ_STANDALONE and is
#                          registered as a ctest seed test over its corpus,
#                          so MSVC, gcc and the sanitizer jobs run the same
#                          LLVMFuzzerTestOneInput entry point on known
#                          inputs. Crashes there are regressions, not
#                          discoveries.

if(RETK_WITH_FUZZERS AND NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR
            "RETK_WITH_FUZZERS needs clang: ${CMAKE_C_COMPILER_ID} has no "
            "libFuzzer runtime. Configure with -DCMAKE_C_COMPILER=clang.")
endif()

function(retk_add_fuzzer name)
    add_executable(${name} ${name}.c)
    target_include_directories(${name} PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(${name} PRIVATE retk_core retk_warnings)

    if(RETK_WITH_FUZZERS)
        # fuzzer-no-link keeps libFuzzer's main out of the compile step so
        # the object still builds like any other translation unit.
        target_compile_options(${name} PRIVATE -fsanitize=fuzzer-no-link)
        target_link_options(${name} PRIVATE -fsanitize=fuzzer)
        return()
    endif()

    target_compile_definitions(${name} PRIVATE RETK_FUZZ_STANDALONE=1)

    file(GLOB seeds CONFIGURE_DEPENDS
         "${CMAKE_SOURCE_DIR}/tests/fixtures/fuzz/${ARGN}/*.bin"
         "${CMAKE_SOURCE_DIR}/tests/fixtures/fuzz/${ARGN}/*.elf"
         "${CMAKE_SOURCE_DIR}/tests/fixtures/fuzz/${ARGN}/*.json")
    if(NOT seeds)
        message(STATUS "fuzz: no seeds for ${name}; seed test not registered")
        return()
    endif()
    add_test(NAME ${name}_seed COMMAND ${name} ${seeds})
endfunction()

retk_add_fuzzer(fuzz_loader loader)
retk_add_fuzzer(fuzz_json json)
retk_add_fuzzer(fuzz_disasm disasm)
