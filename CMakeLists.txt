# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20)
project(retk VERSION 0.3.0 LANGUAGES C)

# The ABI tag is versioned independently of the project: a release may add
# API surface without breaking what 0.1.0 clients already compile against.
# The expected value is repeated here so a change has to be deliberate.
set(RETK_ABI_EXPECTED "0.1.0")

# The public header is the ABI authority for clients that compile against a
# vendored include tree; a silent divergence between it and project() would
# ship a library whose reported version lies. Break the configure instead.
function(retk_require_version_macro name expected)
    file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/include/retk/version.h"
         lines REGEX "^#define +${name} +")
    if(NOT lines)
        message(FATAL_ERROR "include/retk/version.h: ${name} is missing")
    endif()
    string(REGEX REPLACE "^#define +${name} +" "" value "${lines}")
    string(STRIP "${value}" value)
    string(REPLACE "\"" "" value "${value}")
    if(NOT value STREQUAL expected)
        message(FATAL_ERROR
            "version mismatch: version.h says ${name}=${value}, "
            "CMake project says ${expected}")
    endif()
endfunction()

retk_require_version_macro(RETK_VERSION_MAJOR "${PROJECT_VERSION_MAJOR}")
retk_require_version_macro(RETK_VERSION_MINOR "${PROJECT_VERSION_MINOR}")
retk_require_version_macro(RETK_VERSION_PATCH "${PROJECT_VERSION_PATCH}")
retk_require_version_macro(RETK_VERSION_STRING "${PROJECT_VERSION}")
retk_require_version_macro(RETK_ABI_VERSION "${RETK_ABI_EXPECTED}")

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(RETK_WERROR "Treat compiler warnings as errors" OFF)
option(RETK_WITH_X64DBG "Build the x64dbg plugin" OFF)
option(RETK_WITH_UNICORN "Build the isolated CPU emulation backend" OFF)
option(RETK_WITH_KEYSTONE "Build the optional assembly backend" OFF)
option(RETK_WITH_FUZZERS
       "Build the fuzz targets as libFuzzer binaries (clang only)" OFF)

if(RETK_WITH_X64DBG)
    if(NOT WIN32)
        message(FATAL_ERROR "The x64dbg plugin can only be built on Windows")
    endif()
    enable_language(CXX)
    set(CMAKE_CXX_STANDARD 17)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
    set(CMAKE_CXX_EXTENSIONS OFF)
    if(MSVC)
        set(CMAKE_MSVC_RUNTIME_LIBRARY
            "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    endif()
endif()

set(RETK_HAVE_UNICORN OFF)
if(RETK_WITH_UNICORN)
    if(DEFINED ENV{UNICORN_ROOT} AND NOT UNICORN_ROOT)
        set(UNICORN_ROOT "$ENV{UNICORN_ROOT}" CACHE PATH "Unicorn prefix")
    endif()
    find_path(UNICORN_INCLUDE_DIR NAMES unicorn/unicorn.h
              HINTS "${UNICORN_ROOT}" PATH_SUFFIXES include)
    if(WIN32)
        find_file(UNICORN_RUNTIME NAMES unicorn.dll
                  HINTS "${UNICORN_ROOT}" PATH_SUFFIXES lib bin)
    else()
        find_library(UNICORN_RUNTIME NAMES unicorn libunicorn.so.2
                     HINTS "${UNICORN_ROOT}" PATH_SUFFIXES lib lib64)
    endif()
    if(UNICORN_INCLUDE_DIR AND UNICORN_RUNTIME)
        set(RETK_HAVE_UNICORN ON)
    else()
        message(STATUS "Unicorn not found; isolated emulation stays disabled")
    endif()
endif()

set(RETK_HAVE_KEYSTONE OFF)
if(RETK_WITH_KEYSTONE)
    if(DEFINED ENV{KEYSTONE_ROOT} AND NOT KEYSTONE_ROOT)
        set(KEYSTONE_ROOT "$ENV{KEYSTONE_ROOT}" CACHE PATH "Keystone prefix")
    endif()
    if(WIN32)
        find_file(KEYSTONE_RUNTIME NAMES keystone.dll
                  HINTS "${KEYSTONE_ROOT}" PATH_SUFFIXES lib bin)
    else()
        find_library(KEYSTONE_RUNTIME NAMES keystone libkeystone.so.0
                     HINTS "${KEYSTONE_ROOT}" PATH_SUFFIXES lib lib64)
    endif()
    if(KEYSTONE_RUNTIME)
        set(RETK_HAVE_KEYSTONE ON)
    else()
        message(STATUS "Keystone not found; assembler backend stays disabled")
    endif()
endif()

include(cmake/retk-warnings.cmake)
find_package(Threads REQUIRED)

option(RETK_WITH_CAPSTONE "Build the Capstone disassembly backend when present" ON)
set(RETK_HAVE_CAPSTONE OFF)
if(RETK_WITH_CAPSTONE)
    # CAPSTONE_ROOT points at a local install prefix (include/ + lib/); a system
    # package or CMAKE_PREFIX_PATH works without it.
    if(DEFINED ENV{CAPSTONE_ROOT} AND NOT CAPSTONE_ROOT)
        set(CAPSTONE_ROOT "$ENV{CAPSTONE_ROOT}" CACHE PATH "Capstone prefix")
    endif()
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(CAPSTONE QUIET IMPORTED_TARGET capstone)
        if(CAPSTONE_FOUND)
            set(RETK_HAVE_CAPSTONE ON)
        endif()
    endif()
    if(NOT RETK_HAVE_CAPSTONE)
        find_path(CAPSTONE_INCLUDE_DIR NAMES capstone/capstone.h
                  HINTS "${CAPSTONE_ROOT}" PATH_SUFFIXES include)
        find_library(CAPSTONE_LIBRARY NAMES capstone
                     HINTS "${CAPSTONE_ROOT}" PATH_SUFFIXES lib)
        if(CAPSTONE_INCLUDE_DIR AND CAPSTONE_LIBRARY)
            set(RETK_HAVE_CAPSTONE ON)
        endif()
    endif()
    if(NOT RETK_HAVE_CAPSTONE)
        message(STATUS "Capstone not found; the disassembly backend stays disabled")
    endif()
endif()

include(cmake/sources-lane-b.cmake)

set(RETK_CORE_SOURCES
    src/core/api.c
    src/core/arena.c
    src/core/capabilities.c
    src/core/context.c
    src/core/error.c
    src/core/json_parse.c
    src/core/json_writer.c
    src/core/log.c
    src/core/status.c
    src/core/time.c
    src/core/version.c
    src/assemble/keystone_backend.c
    src/emulate/unicorn_backend.c
    src/jobs/cancel.c
    src/jobs/event_bus.c
    src/jobs/queue.c
    src/jobs/worker_pool.c
    src/thread/cond.c
    src/thread/mutex.c
    src/thread/thread.c
    src/disasm/format.c
    src/loader/binary.c
    src/loader/elf.c
    src/loader/elf_imports.c
    src/loader/elf_sections.c
    src/loader/mmap_ro.c
    src/loader/pe.c
    src/loader/sha256.c
    src/loader/strings.c
    src/mcp/install.c
    src/mcp/server.c
    src/mcp/tools.c
    src/persist/project.c
)

# A strong Lane B registration object is extracted from the static archive
# only because context.c leaves retk_lane_b_init undefined. A weak fallback
# compiled next to retk_initialize would satisfy that call and the registration
# object would never be pulled, so the no-op lives in its own file and is
# omitted whenever a usable registration exists.
list(FIND RETK_LANE_B_SOURCES "src/disasm/register.c" RETK_LANE_B_REGISTER_INDEX)
if(NOT RETK_HAVE_CAPSTONE)
    list(REMOVE_ITEM RETK_LANE_B_SOURCES src/disasm/register.c)
    list(FIND RETK_LANE_B_SOURCES "src/disasm/register.c" RETK_LANE_B_REGISTER_INDEX)
endif()
if(RETK_HAVE_CAPSTONE AND NOT RETK_LANE_B_REGISTER_INDEX EQUAL -1)
    set(RETK_LANE_B_LINKED ON)
else()
    set(RETK_LANE_B_LINKED OFF)
endif()
if(NOT RETK_LANE_B_LINKED)
    list(APPEND RETK_CORE_SOURCES src/core/lane_b_stub.c)
endif()

add_library(retk_core STATIC ${RETK_CORE_SOURCES})
set_target_properties(retk_core PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR})
target_include_directories(retk_core
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(retk_core PUBLIC Threads::Threads)
target_link_libraries(retk_core PRIVATE retk_warnings)
if(NOT WIN32)
    target_compile_definitions(retk_core PRIVATE _GNU_SOURCE)
endif()
if(RETK_HAVE_CAPSTONE)
    target_compile_definitions(retk_core PRIVATE RETK_HAVE_CAPSTONE=1)
    if(TARGET PkgConfig::CAPSTONE)
        target_link_libraries(retk_core PRIVATE PkgConfig::CAPSTONE)
    else()
        # SYSTEM keeps third-party header warnings (capstone.h uses C23-style
        # large enumerators) out of this project's -Werror surface.
        target_include_directories(retk_core SYSTEM PRIVATE ${CAPSTONE_INCLUDE_DIR})
        target_link_libraries(retk_core PRIVATE ${CAPSTONE_LIBRARY})
    endif()
endif()
if(RETK_HAVE_UNICORN)
    get_filename_component(RETK_UNICORN_LIBRARY_NAME "${UNICORN_RUNTIME}" NAME)
    target_compile_definitions(retk_core PRIVATE RETK_HAVE_UNICORN=1)
    target_compile_definitions(retk_core PRIVATE
        "RETK_UNICORN_LIBRARY_PATH=\"${RETK_UNICORN_LIBRARY_NAME}\"")
    target_include_directories(retk_core SYSTEM PRIVATE ${UNICORN_INCLUDE_DIR})
endif()
if(RETK_HAVE_KEYSTONE)
    get_filename_component(RETK_KEYSTONE_LIBRARY_NAME "${KEYSTONE_RUNTIME}" NAME)
    target_compile_definitions(retk_core PRIVATE RETK_HAVE_KEYSTONE=1)
    target_compile_definitions(retk_core PRIVATE
        "RETK_KEYSTONE_LIBRARY_PATH=\"${RETK_KEYSTONE_LIBRARY_NAME}\"")
endif()

# dlopen/dlsym for the plugin host; empty on platforms without libdl.
if(CMAKE_DL_LIBS)
    target_link_libraries(retk_core PRIVATE ${CMAKE_DL_LIBS})
endif()

if(RETK_LANE_B_SOURCES)
    target_sources(retk_core PRIVATE ${RETK_LANE_B_SOURCES})
endif()

# libFuzzer only records edges from translation units it instruments: a fuzz
# target linking an uninstrumented retk_core exercises the harness and
# nothing else, so exec/s climbs while cov stays frozen at a dozen. Turning
# the core on in fuzz builds costs a sanitizer runtime in every binary of
# that build, and the runtime supplies the coverage callbacks as weak
# defaults -- the fuzz CI job passes -fsanitize=address,undefined for this.
if(RETK_WITH_FUZZERS)
    if(NOT CMAKE_C_FLAGS MATCHES "-fsanitize=")
        message(FATAL_ERROR
                "RETK_WITH_FUZZERS instruments retk_core for libFuzzer, so "
                "every binary in this build must link a sanitizer runtime "
                "that provides the coverage callbacks. Configure with "
                "-DCMAKE_C_FLAGS=\"-fsanitize=address,undefined\" "
                "(the fuzz CI job does exactly this).")
    endif()
    target_compile_options(retk_core PRIVATE -fsanitize=fuzzer-no-link)
endif()

add_executable(retk
    src/cli/main.c
    src/cli/usage.c
    src/cli/cmd_caps.c
    src/cli/cmd_disasm.c
    src/cli/cmd_assemble.c
    src/cli/cmd_emulate.c
    src/cli/cmd_entropy.c
    src/cli/cmd_inspect.c
    src/cli/cmd_analyze.c
    src/cli/cmd_xrefs.c
    src/cli/cmd_project.c
    src/cli/cmd_mcp.c
)
target_include_directories(retk PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(retk PRIVATE retk_core retk_warnings)
if(UNIX)
    target_link_libraries(retk PRIVATE m)
endif()

if(RETK_HAVE_UNICORN AND WIN32)
    add_custom_command(TARGET retk POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${UNICORN_RUNTIME}" "$<TARGET_FILE_DIR:retk>"
        VERBATIM)
endif()
if(RETK_HAVE_KEYSTONE AND WIN32)
    add_custom_command(TARGET retk POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${KEYSTONE_RUNTIME}" "$<TARGET_FILE_DIR:retk>"
        VERBATIM)
endif()

if(RETK_WITH_X64DBG)
    add_subdirectory(integrations/x64dbg)
endif()

include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()

# --- Fase 10: install e fonte reprodutível --------------------------------
include(GNUInstallDirs)

install(TARGETS retk RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS retk_core
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY include/retk DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES man/retk.1 DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)

# Static core: pkg-config is how a source consumer learns the private link
# set (capstone, threads, dl) without hard-coding it.
if(UNIX)
    set(RETK_PC_REQUIRES "")
    set(RETK_PC_LIBS_PRIVATE "")
    if(RETK_HAVE_CAPSTONE)
        set(RETK_PC_REQUIRES "capstone")
    endif()
    foreach(retk_pc_lib IN LISTS CMAKE_THREAD_LIBS_INIT CMAKE_DL_LIBS)
        if(retk_pc_lib MATCHES "^-")
            string(APPEND RETK_PC_LIBS_PRIVATE " ${retk_pc_lib}")
        elseif(retk_pc_lib)
            string(APPEND RETK_PC_LIBS_PRIVATE " -l${retk_pc_lib}")
        endif()
    endforeach()
    configure_file(cmake/retk_core.pc.in
                   ${CMAKE_CURRENT_BINARY_DIR}/retk_core.pc @ONLY)
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/retk_core.pc
            DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
endif()

set(RETK_DIST_NAME "retk-${PROJECT_VERSION}")
find_program(TAR_EXECUTABLE NAMES tar)
if(TAR_EXECUTABLE)
    execute_process(COMMAND "${TAR_EXECUTABLE}" --version
                    OUTPUT_VARIABLE RETK_TAR_VERSION
                    ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(RETK_TAR_VERSION MATCHES "GNU tar")
        set(RETK_TAR_REPRO_FLAGS
            --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner
            --format=gnu --transform "s,^,${RETK_DIST_NAME}/,")
    else()
        # bsdtar on the Windows dev host lacks --sort; releases are cut on
        # Linux CI, where this block picks the reproducible flags.
        set(RETK_TAR_REPRO_FLAGS "")
        message(STATUS "dist: non-GNU tar; the tarball is not bit-reproducible here")
    endif()
    add_custom_target(dist
        COMMAND ${CMAKE_COMMAND} -E rm -f
                ${CMAKE_BINARY_DIR}/dist/${RETK_DIST_NAME}.tar.gz
        COMMAND ${CMAKE_COMMAND} -E make_directory
                ${CMAKE_BINARY_DIR}/dist
        COMMAND "${TAR_EXECUTABLE}" ${RETK_TAR_REPRO_FLAGS}
                -czf ${CMAKE_BINARY_DIR}/dist/${RETK_DIST_NAME}.tar.gz
                CMakeLists.txt CMakePresets.json LICENSE README.md cmake
                include scripts src tests man debian packaging .github
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "source tarball ${RETK_DIST_NAME}.tar.gz"
        VERBATIM)
else()
    message(STATUS "dist: tar not found; the dist target is disabled")
endif()

set(CPACK_SOURCE_GENERATOR "TGZ")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_SOURCE_PACKAGE_FILE_NAME "${RETK_DIST_NAME}")
set(CPACK_SOURCE_IGNORE_FILES "/build/;\\\\.git/;\\\\.obj$;\\\\.pdb$;\\\\.exe$")

# Binary packages. CPack DEB/RPM is the fast path for a PPA, COPR or a
# self-hosted repo; debian/ and packaging/ carry the native package sources.
set(CPACK_PACKAGE_NAME "retk")
set(CPACK_PACKAGE_VENDOR "RETK contributors")
set(CPACK_PACKAGE_CONTACT "nocturnallamentx-hash <nocturnal.lamentx@gmail.com>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
    "Modular reverse-engineering toolkit for ELF and PE binaries")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/nocturnallamentx-hash/retk")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_SOURCE_DIR}/LICENSE")
if(WIN32)
    set(CPACK_GENERATOR "TGZ;ZIP")
else()
    set(CPACK_GENERATOR "TGZ;DEB;RPM")
    set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER "${CPACK_PACKAGE_CONTACT}")
    set(CPACK_DEBIAN_PACKAGE_SECTION "devel")
    # dpkg-shlibdeps runs at packaging time and turns the real DT_NEEDED
    # entries into versioned Depends.
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
    set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
    set(CPACK_RPM_PACKAGE_LICENSE "Apache-2.0")
    set(CPACK_RPM_PACKAGE_GROUP "Development/Tools")
    set(CPACK_RPM_PACKAGE_REQUIRES "capstone")
endif()
include(CPack)
