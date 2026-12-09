#include "internal/plugin_internal.h"

#include <string.h>

retk_status_t retk_plugin_abi_validate(const retk_plugin_descriptor_t *d)
{
    size_t i;

    if (d == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (d->abi_version != RETK_PLUGIN_ABI_VERSION) {
        return RETK_E_UNSUPPORTED;
    }
    if (d->name == NULL || d->name[0] == '\0' ||
        d->version == NULL || d->version[0] == '\0' ||
        d->initialize == NULL || d->shutdown == NULL) {
        return RETK_E_FORMAT;
    }
    if (d->extension_count > 0u && d->extensions == NULL) {
        return RETK_E_FORMAT;
    }
    for (i = 0; i < d->extension_count; ++i) {
        const retk_extension_t *e = &d->extensions[i];

        if (e->name == NULL || e->name[0] == '\0' || e->iface == NULL ||
            e->kind > RETK_EXT_SIGNATURE) {
            return RETK_E_FORMAT;
        }
    }
    return RETK_OK;
}
