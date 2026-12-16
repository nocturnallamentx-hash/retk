# SPDX-License-Identifier: Apache-2.0

function(retk_add_test name)
    add_executable(${name} unit/${name}.c)
    target_include_directories(${name} PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(${name} PRIVATE retk_core retk_warnings)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

# Tests that open fixture files resolve them from the repository root.
function(retk_test_from_source_dir name)
    set_tests_properties(${name} PROPERTIES
                         WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endfunction()

# --- Lane A: core, loader, jobs -------------------------------------------
retk_add_test(status_test)
retk_add_test(arena_test)
retk_add_test(jobs_test)
retk_add_test(loader_test)
retk_add_test(open_memory_test)
retk_test_from_source_dir(open_memory_test)
retk_add_test(pe_loader_test)
retk_add_test(strings_test)
retk_add_test(sha256_test)
retk_add_test(imports_test)
retk_add_test(json_parse_test)
retk_add_test(mcp_test)

# --- Lane B: arch, analysis, decompiler, agent, TUI, plugins, debugger ----
retk_add_test(arch_test)
retk_add_test(analysis_test)
retk_add_test(callgraph_test)
retk_add_test(signature_test)
retk_add_test(sidecar_client_test)
retk_add_test(stream_test)
retk_add_test(session_test)
retk_add_test(supervisor_test)
retk_add_test(agent_test)
retk_add_test(tui_test)
retk_add_test(plugin_test)
retk_add_test(debugger_test)
retk_add_test(lane_b_inventory_test)
retk_test_from_source_dir(lane_b_inventory_test)

# --- CLI smoke tests -------------------------------------------------------
if(TARGET retk)
    add_test(NAME entropy_cli
             COMMAND retk entropy $<TARGET_FILE:loader_test>)
    set_tests_properties(entropy_cli PROPERTIES
                         PASS_REGULAR_EXPRESSION "entropy=[0-9]")

    # xrefs decodes instructions, so it needs the Capstone backend; without
    # it the command reports "no disassembly backend is registered" and the
    # test could never pass in a valid configuration.
    if(RETK_HAVE_CAPSTONE)
        add_test(NAME xrefs_cli
                 COMMAND retk xrefs ${CMAKE_SOURCE_DIR}/tests/fixtures/elf/mini.elf
                         --count 64)
        set_tests_properties(xrefs_cli PROPERTIES
                             PASS_REGULAR_EXPRESSION "xrefs=[0-9]")
    endif()
endif()

# --- Capstone-gated tests -------------------------------------------------
if(RETK_HAVE_CAPSTONE)
    retk_add_test(disasm_capstone_test)
    retk_test_from_source_dir(disasm_capstone_test)
    if(TARGET PkgConfig::CAPSTONE)
        target_link_libraries(disasm_capstone_test PRIVATE PkgConfig::CAPSTONE)
    else()
        target_include_directories(disasm_capstone_test SYSTEM PRIVATE
                                   ${CAPSTONE_INCLUDE_DIR})
        target_link_libraries(disasm_capstone_test PRIVATE ${CAPSTONE_LIBRARY})
    endif()

    retk_add_test(analyze_api_test)
    retk_test_from_source_dir(analyze_api_test)
endif()

# --- Fuzz targets ----------------------------------------------------------
# Seed tests by default; libFuzzer binaries with -DRETK_WITH_FUZZERS=ON.
add_subdirectory(fuzz)
