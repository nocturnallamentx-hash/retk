#include "internal/plugin_internal.h"

#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#endif

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *back = strrchr(path, '\\');

    if (back != NULL && (slash == NULL || back > slash)) {
        slash = back;
    }
    return slash == NULL ? path : slash + 1;
}

retk_status_t retk_plugin_resolve_path(const char *candidate,
                                       const char *const *dirs,
                                       size_t dir_count,
                                       char *out, size_t cap)
{
    const char *base;
    size_t i;

    if (candidate == NULL || dirs == NULL || out == NULL || cap == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    out[0] = '\0';
    if (candidate[0] == '\0' || strstr(candidate, "..") != NULL) {
        return RETK_E_PERMISSION;
    }
    base = base_name(candidate);
    if (base[0] == '\0') {
        return RETK_E_PERMISSION;
    }
    for (i = 0; i < dir_count; ++i) {
        char expected[RETK_PLUGIN_PATH_MAX];

        if (dirs[i] == NULL || dirs[i][0] == '\0') {
            continue;
        }
        if (snprintf(expected, sizeof(expected), "%s/%s", dirs[i], base) < 0) {
            continue;
        }
        if (strcmp(expected, candidate) == 0) {
            if (strlen(candidate) >= cap) {
                return RETK_E_OUT_OF_MEMORY;
            }
            strcpy(out, candidate);
            return RETK_OK;
        }
    }
    return RETK_E_PERMISSION;
}

void *retk_plugin_dlopen(const char *path)
{
#if defined(_WIN32)
    return (void *)LoadLibraryA(path);
#else
    return dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
}

void *retk_plugin_dlsym(void *handle, const char *symbol)
{
#if defined(_WIN32)
    return (void *)GetProcAddress((HMODULE)handle, symbol);
#else
    return dlsym(handle, symbol);
#endif
}

void retk_plugin_dlclose(void *handle)
{
    if (handle == NULL) {
        return;
    }
#if defined(_WIN32)
    (void)FreeLibrary((HMODULE)handle);
#else
    (void)dlclose(handle);
#endif
}
