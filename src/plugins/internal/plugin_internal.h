#ifndef RETK_PLUGIN_INTERNAL_H
#define RETK_PLUGIN_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include <retk/retk.h>
#include <retk/plugin.h>

#define RETK_PLUGIN_MAX 32u
#define RETK_PLUGIN_PATH_MAX 260u

typedef struct {
    const retk_plugin_descriptor_t *descriptors[RETK_PLUGIN_MAX];
    void *handles[RETK_PLUGIN_MAX];
    char paths[RETK_PLUGIN_MAX][RETK_PLUGIN_PATH_MAX];
    size_t count;
} retk_plugin_host_t;

retk_status_t retk_plugin_abi_validate(const retk_plugin_descriptor_t *d);

/* Path trust ADR-0007 §4.4: explicit dirs only, no relative paths. */
retk_status_t retk_plugin_resolve_path(const char *candidate,
                                       const char *const *dirs,
                                       size_t dir_count,
                                       char *out, size_t cap);
void *retk_plugin_dlopen(const char *path);
void *retk_plugin_dlsym(void *handle, const char *symbol);
void retk_plugin_dlclose(void *handle);

retk_status_t retk_plugin_host_init(retk_plugin_host_t *host);
retk_status_t retk_plugin_host_add(retk_plugin_host_t *host,
                                   const retk_plugin_descriptor_t *descriptor,
                                   void *handle, const char *path,
                                   retk_context_t *ctx);
/* Resolves the path inside dirs, dlopens, reads the exported descriptor,
   validates the ABI and registers. No auto-discovery (ADR-0007 §4.3). */
retk_status_t retk_plugin_host_load(retk_plugin_host_t *host,
                                    retk_context_t *ctx, const char *candidate,
                                    const char *const *dirs, size_t dir_count);
void retk_plugin_host_shutdown(retk_plugin_host_t *host);
retk_status_t retk_plugin_host_list(const retk_plugin_host_t *host,
                                    char *buf, size_t cap, size_t *used);

#endif /* RETK_PLUGIN_INTERNAL_H */
