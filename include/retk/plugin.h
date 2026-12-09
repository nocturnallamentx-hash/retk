/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_PLUGIN_H
#define RETK_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#include "retk/status.h"
#include "retk/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Plugin ABI (ADR-0007). A plugin is a shared object exporting exactly one
 * symbol, RETK_PLUGIN_ENTRY_SYMBOL, with type retk_plugin_descriptor_fn.
 *
 * ABI compatibility is checked byte-for-byte through
 * retk_plugin_descriptor_t.abi_version; the host refuses any descriptor whose
 * version differs. Additive fields require a new ABI version, never a silent
 * size change.
 *
 * Ownership: everything the descriptor points at is owned by the plugin and
 * must stay alive until shutdown() returns. The host never frees plugin
 * strings or interfaces.
 */
#define RETK_PLUGIN_ABI_VERSION 1u
#define RETK_PLUGIN_ENTRY_SYMBOL "retk_plugin_descriptor"

typedef enum {
    RETK_EXT_DECODER = 0,
    RETK_EXT_LOADER,
    RETK_EXT_ANALYZER,
    RETK_EXT_EXPORTER,
    RETK_EXT_SIGNATURE
} retk_extension_kind_t;

/* iface points at a kind-specific vtable defined by the extension contract. */
typedef struct {
    retk_extension_kind_t kind;
    const char           *name;
    void                 *iface;
} retk_extension_t;

typedef struct {
    uint32_t    abi_version;    /* must equal RETK_PLUGIN_ABI_VERSION */
    const char *name;           /* non-empty, owned by the plugin */
    const char *version;        /* non-empty, owned by the plugin */
    retk_status_t (*initialize)(retk_context_t *ctx);
    void          (*shutdown)(void);
    const retk_extension_t *extensions;
    size_t                  extension_count;
} retk_plugin_descriptor_t;

typedef const retk_plugin_descriptor_t *(*retk_plugin_descriptor_fn)(void);

#ifdef __cplusplus
}
#endif

#endif /* RETK_PLUGIN_H */
