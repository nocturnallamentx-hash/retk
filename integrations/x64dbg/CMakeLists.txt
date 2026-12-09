set(X64DBG_SDK_ROOT "" CACHE PATH "x64dbg source or SDK root")
if(NOT X64DBG_SDK_ROOT AND DEFINED ENV{X64DBG_SDK_ROOT})
    set(X64DBG_SDK_ROOT "$ENV{X64DBG_SDK_ROOT}")
endif()

if(NOT X64DBG_SDK_ROOT OR
   NOT EXISTS "${X64DBG_SDK_ROOT}/pluginsdk/bridgemain.h" OR
   NOT EXISTS "${X64DBG_SDK_ROOT}/pluginsdk/_plugins.h")
    message(FATAL_ERROR
        "Set X64DBG_SDK_ROOT to an x64dbg checkout or SDK root containing pluginsdk/bridgemain.h and pluginsdk/_plugins.h")
endif()

if(NOT RETK_HAVE_CAPSTONE)
    message(FATAL_ERROR
        "The x64dbg plugin needs Capstone; install it and set CAPSTONE_ROOT")
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    file(GLOB_RECURSE X64DBG_IMPORT_LIBRARIES CONFIGURE_DEPENDS
        "${X64DBG_SDK_ROOT}/pluginsdk/*_x64.lib"
        "${X64DBG_SDK_ROOT}/pluginsdk/x64*.lib")
    set(RETK_X64DBG_SUFFIX ".dp64")
else()
    file(GLOB_RECURSE X64DBG_IMPORT_LIBRARIES CONFIGURE_DEPENDS
        "${X64DBG_SDK_ROOT}/pluginsdk/*_x86.lib"
        "${X64DBG_SDK_ROOT}/pluginsdk/x32*.lib")
    set(RETK_X64DBG_SUFFIX ".dp32")
endif()

if(NOT X64DBG_IMPORT_LIBRARIES)
    message(FATAL_ERROR
        "No architecture-matched x64dbg plugin SDK import libraries were found under ${X64DBG_SDK_ROOT}/pluginsdk")
endif()

add_library(retk_x64dbg SHARED retk_x64dbg.cpp)
target_include_directories(retk_x64dbg PRIVATE "${X64DBG_SDK_ROOT}")
target_link_libraries(retk_x64dbg PRIVATE retk_core ${X64DBG_IMPORT_LIBRARIES})
set_target_properties(retk_x64dbg PROPERTIES
    PREFIX ""
    OUTPUT_NAME "retk"
    SUFFIX "${RETK_X64DBG_SUFFIX}")
