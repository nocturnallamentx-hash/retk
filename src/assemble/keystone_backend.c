#include "retk/assemble.h"

#include <stdlib.h>
#include <string.h>

#include "core/internal.h"

#if defined(RETK_HAVE_KEYSTONE)
#include <stdbool.h>

#ifndef RETK_KEYSTONE_LIBRARY_PATH
#if defined(_WIN32)
#define RETK_KEYSTONE_LIBRARY_PATH "keystone.dll"
#elif defined(__APPLE__)
#define RETK_KEYSTONE_LIBRARY_PATH "libkeystone.dylib"
#else
#define RETK_KEYSTONE_LIBRARY_PATH "libkeystone.so"
#endif
#endif

#if defined(_WIN32)
#include <windows.h>
typedef HMODULE retk_keystone_library_t;
#else
#include <dlfcn.h>
typedef void *retk_keystone_library_t;
#endif

typedef struct ks_struct ks_engine;
typedef int (*retk_ks_open_fn)(int arch, int mode, ks_engine **engine);
typedef int (*retk_ks_close_fn)(ks_engine *engine);
typedef unsigned int (*retk_ks_version_fn)(unsigned int *major,
                                           unsigned int *minor);
typedef int (*retk_ks_assemble_fn)(ks_engine *engine, const char *assembly,
                                   uint64_t address, unsigned char **encoding,
                                   size_t *encoding_size, size_t *statement_count);
typedef void (*retk_ks_free_fn)(unsigned char *memory);
typedef int (*retk_ks_errno_fn)(ks_engine *engine);

typedef struct {
    retk_ks_open_fn open;
    retk_ks_close_fn close;
    retk_ks_version_fn version;
    retk_ks_assemble_fn assemble;
    retk_ks_free_fn free_memory;
    retk_ks_errno_fn last_error;
} retk_keystone_api_t;

static void *retk_keystone_symbol(retk_keystone_library_t library,
                                  const char *name)
{
#if defined(_WIN32)
    union {
        FARPROC function;
        void *pointer;
    } symbol;

    symbol.function = GetProcAddress(library, name);
    return symbol.pointer;
#else
    return dlsym(library, name);
#endif
}

static void retk_keystone_unload(retk_keystone_library_t library)
{
#if defined(_WIN32)
    if (library != NULL) {
        (void)FreeLibrary(library);
    }
#else
    if (library != NULL) {
        (void)dlclose(library);
    }
#endif
}

static retk_keystone_library_t retk_keystone_load_library(void)
{
    retk_keystone_library_t library;

#if defined(_WIN32)
    library = LoadLibraryA(RETK_KEYSTONE_LIBRARY_PATH);
    if (library == NULL) {
        library = LoadLibraryA("keystone.dll");
    }
#elif defined(__APPLE__)
    library = dlopen(RETK_KEYSTONE_LIBRARY_PATH, RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        library = dlopen("libkeystone.dylib", RTLD_NOW | RTLD_LOCAL);
    }
#else
    library = dlopen(RETK_KEYSTONE_LIBRARY_PATH, RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        library = dlopen("libkeystone.so.0", RTLD_NOW | RTLD_LOCAL);
    }
    if (library == NULL) {
        library = dlopen("libkeystone.so", RTLD_NOW | RTLD_LOCAL);
    }
#endif
    return library;
}

static int retk_keystone_load_api(retk_keystone_library_t library,
                                  retk_keystone_api_t *api)
{
    void *symbol;

#define RETK_KEYSTONE_LOAD(member, symbol_name) \
    do { \
        symbol = retk_keystone_symbol(library, symbol_name); \
        if (symbol == NULL || sizeof(symbol) != sizeof(api->member)) { \
            return 0; \
        } \
        memcpy(&api->member, &symbol, sizeof(symbol)); \
    } while (0)

    RETK_KEYSTONE_LOAD(open, "ks_open");
    RETK_KEYSTONE_LOAD(close, "ks_close");
    RETK_KEYSTONE_LOAD(version, "ks_version");
    RETK_KEYSTONE_LOAD(assemble, "ks_asm");
    RETK_KEYSTONE_LOAD(free_memory, "ks_free");
    RETK_KEYSTONE_LOAD(last_error, "ks_errno");
#undef RETK_KEYSTONE_LOAD
    return 1;
}

static retk_status_t retk_keystone_error(int error)
{
    if (error == 1) {
        return RETK_E_OUT_OF_MEMORY;
    }
    if (error == 2 || error == 4) {
        return RETK_E_ARCH;
    }
    if (error >= 128) {
        return RETK_E_FORMAT;
    }
    return RETK_E_STATE;
}

int retk_assembler_available(void)
{
    retk_keystone_library_t library = retk_keystone_load_library();
    retk_keystone_api_t api;
    unsigned int major = 0u;
    unsigned int minor = 0u;
    int available;

    if (library == NULL || !retk_keystone_load_api(library, &api)) {
        retk_keystone_unload(library);
        return 0;
    }
    (void)api.version(&major, &minor);
    available = major == 0u && minor == 9u;
    retk_keystone_unload(library);
    return available;
}

retk_status_t retk_assemble(retk_arch_t arch, uint64_t address,
                            const char *assembly, uint8_t **out_bytes,
                            size_t *out_size, size_t *out_statements,
                            int32_t *out_engine_error)
{
    retk_keystone_library_t library;
    retk_keystone_api_t api;
    ks_engine *engine = NULL;
    unsigned int major = 0u;
    unsigned int minor = 0u;
    unsigned char *encoding = NULL;
    size_t encoding_size = 0u;
    size_t statement_count = 0u;
    uint8_t *copy = NULL;
    int keystone_arch;
    int mode;
    int error;
    int assemble_result;
    retk_status_t status;

    if (out_bytes == NULL || out_size == NULL || assembly == NULL ||
        assembly[0] == '\0' || strlen(assembly) > (size_t)1048576u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out_bytes = NULL;
    *out_size = 0u;
    if (out_statements != NULL) {
        *out_statements = 0u;
    }
    if (out_engine_error != NULL) {
        *out_engine_error = 0;
    }
    if (arch == RETK_ARCH_X86) {
        keystone_arch = 4;
        mode = 4;
    } else if (arch == RETK_ARCH_X86_64) {
        keystone_arch = 4;
        mode = 8;
    } else if (arch == RETK_ARCH_ARM64) {
        keystone_arch = 2;
        mode = 0;
    } else if (arch == RETK_ARCH_ARM) {
        keystone_arch = 1;
        mode = 1;
    } else if (arch == RETK_ARCH_THUMB) {
        keystone_arch = 1;
        mode = 16;
    } else {
        return RETK_E_ARCH;
    }
    library = retk_keystone_load_library();
    if (library == NULL || !retk_keystone_load_api(library, &api)) {
        retk_keystone_unload(library);
        return RETK_E_UNSUPPORTED;
    }
    (void)api.version(&major, &minor);
    if (major != 0u || minor != 9u) {
        retk_keystone_unload(library);
        return RETK_E_UNSUPPORTED;
    }
    error = api.open(keystone_arch, mode, &engine);
    if (error != 0) {
        retk_keystone_unload(library);
        if (out_engine_error != NULL) {
            *out_engine_error = (int32_t)error;
        }
        return retk_keystone_error(error);
    }
    assemble_result = api.assemble(engine, assembly, address, &encoding,
                                   &encoding_size, &statement_count);
    if (assemble_result != 0) {
        error = api.last_error(engine);
        if (out_engine_error != NULL) {
            *out_engine_error = (int32_t)error;
        }
        status = retk_keystone_error(error);
    } else if (encoding_size == 0u || encoding_size > (size_t)1048576u) {
        status = encoding_size == 0u ? RETK_E_FORMAT : RETK_E_OUT_OF_MEMORY;
    } else {
        copy = (uint8_t *)malloc(encoding_size);
        if (copy == NULL) {
            status = RETK_E_OUT_OF_MEMORY;
        } else {
            memcpy(copy, encoding, encoding_size);
            *out_bytes = copy;
            *out_size = encoding_size;
            if (out_statements != NULL) {
                *out_statements = statement_count;
            }
            status = RETK_OK;
        }
    }
    if (encoding != NULL) {
        api.free_memory(encoding);
    }
    (void)api.close(engine);
    retk_keystone_unload(library);
    return status;
}

void retk_assemble_free(uint8_t *bytes)
{
    free(bytes);
}

#else

int retk_assembler_available(void)
{
    return 0;
}

retk_status_t retk_assemble(retk_arch_t arch, uint64_t address,
                            const char *assembly, uint8_t **out_bytes,
                            size_t *out_size, size_t *out_statements,
                            int32_t *out_engine_error)
{
    (void)arch;
    (void)address;
    (void)assembly;
    (void)out_statements;
    (void)out_engine_error;
    if (out_bytes == NULL || out_size == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out_bytes = NULL;
    *out_size = 0u;
    return RETK_E_UNSUPPORTED;
}

void retk_assemble_free(uint8_t *bytes)
{
    free(bytes);
}

#endif
