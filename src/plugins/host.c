#include "internal/plugin_internal.h"

#include <stdio.h>
#include <string.h>

retk_status_t retk_plugin_host_init(retk_plugin_host_t *host)
{
    if (host == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(host, 0, sizeof(*host));
    return RETK_OK;
}

retk_status_t retk_plugin_host_add(retk_plugin_host_t *host,
                                   const retk_plugin_descriptor_t *descriptor,
                                   void *handle, const char *path,
                                   retk_context_t *ctx)
{
    retk_status_t st;

    if (host == NULL || descriptor == NULL || path == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    st = retk_plugin_abi_validate(descriptor);
    if (st != RETK_OK) {
        return st;
    }
    if (host->count >= RETK_PLUGIN_MAX) {
        return RETK_E_OUT_OF_MEMORY;
    }
    if (descriptor->initialize != NULL) {
        st = descriptor->initialize(ctx);
        if (st != RETK_OK) {
            return st; /* never register a failed plugin */
        }
    }
    host->descriptors[host->count] = descriptor;
    host->handles[host->count] = handle;
    (void)snprintf(host->paths[host->count], sizeof(host->paths[0]), "%s",
                   path);
    ++host->count;
    return RETK_OK;
}

retk_status_t retk_plugin_host_load(retk_plugin_host_t *host,
                                    retk_context_t *ctx, const char *candidate,
                                    const char *const *dirs, size_t dir_count)
{
    char path[RETK_PLUGIN_PATH_MAX];
    void *handle;
    retk_plugin_descriptor_fn entry;
    const retk_plugin_descriptor_t *descriptor;
    retk_status_t st;

    if (host == NULL || candidate == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    st = retk_plugin_resolve_path(candidate, dirs, dir_count, path,
                                  sizeof(path));
    if (st != RETK_OK) {
        return st; /* never touch a path outside the trusted dirs */
    }
    handle = retk_plugin_dlopen(path);
    if (handle == NULL) {
        return RETK_E_IO;
    }
    {
        void *symbol = retk_plugin_dlsym(handle, RETK_PLUGIN_ENTRY_SYMBOL);

        memcpy(&entry, &symbol, sizeof(entry));
    }
    if (entry == NULL) {
        retk_plugin_dlclose(handle);
        return RETK_E_NOT_FOUND;
    }
    descriptor = entry();
    st = retk_plugin_host_add(host, descriptor, handle, path, ctx);
    if (st != RETK_OK) {
        retk_plugin_dlclose(handle);
    }
    return st;
}

void retk_plugin_host_shutdown(retk_plugin_host_t *host)
{
    size_t i = host == NULL ? 0u : host->count;

    while (i > 0u) {
        --i;
        if (host->descriptors[i] != NULL &&
            host->descriptors[i]->shutdown != NULL) {
            host->descriptors[i]->shutdown();
        }
        retk_plugin_dlclose(host->handles[i]);
        host->descriptors[i] = NULL;
        host->handles[i] = NULL;
        host->paths[i][0] = '\0';
    }
    if (host != NULL) {
        host->count = 0u;
    }
}

retk_status_t retk_plugin_host_list(const retk_plugin_host_t *host,
                                    char *buf, size_t cap, size_t *used)
{
    char temp[192];
    size_t i;
    size_t pos = 0;

    if (used == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *used = 0;
    if (host == NULL || buf == NULL || cap == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    buf[0] = '\0';
    if (cap < 3u) {
        return RETK_E_OUT_OF_MEMORY;
    }
    buf[pos++] = '[';
    for (i = 0; i < host->count; ++i) {
        const retk_plugin_descriptor_t *d = host->descriptors[i];
        int n = snprintf(temp, sizeof(temp),
                         "%s{\"name\":\"%s\",\"version\":\"%s\","
                         "\"abi\":%u,\"extensions\":%lu,\"path\":\"%s\"}",
                         i == 0u ? "" : ",", d->name, d->version,
                         d->abi_version,
                         (unsigned long)d->extension_count, host->paths[i]);

        if (n < 0 || (size_t)n >= sizeof(temp) ||
            (size_t)n + pos + 2u >= cap) {
            return RETK_E_OUT_OF_MEMORY;
        }
        memcpy(buf + pos, temp, (size_t)n);
        pos += (size_t)n;
    }
    buf[pos++] = ']';
    buf[pos] = '\0';
    *used = pos;
    return RETK_OK;
}
