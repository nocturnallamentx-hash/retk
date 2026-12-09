# SPDX-License-Identifier: Apache-2.0

add_library(retk_warnings INTERFACE)

if(MSVC)
    target_compile_options(retk_warnings INTERFACE /W4)
    target_compile_options(retk_warnings INTERFACE /experimental:c11atomics)
    target_compile_definitions(retk_warnings INTERFACE _CRT_SECURE_NO_WARNINGS)
    if(RETK_WERROR)
        target_compile_options(retk_warnings INTERFACE /WX)
    endif()
else()
    target_compile_options(retk_warnings INTERFACE
        -Wall
        -Wextra
        -Wpedantic
        -Wshadow
        -Wstrict-prototypes
        -Wmissing-prototypes
        -Wcast-qual
    )
    if(RETK_WERROR)
        target_compile_options(retk_warnings INTERFACE -Werror)
    endif()
endif()
