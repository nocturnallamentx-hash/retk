#include "internal/debug_internal.h"

#include <string.h>

retk_status_t retk_bp_add(retk_debugger_t *d, uint64_t address, int hw)
{
    size_t i;

    if (d == NULL || address == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < d->breakpoint_count; ++i) {
        if (d->breakpoints[i].address == address) {
            d->breakpoints[i].hw = hw;
            d->breakpoints[i].enabled = 1;
            return RETK_OK;
        }
    }
    if (d->breakpoint_count >= RETK_DEBUG_MAX_BREAKPOINTS) {
        return RETK_E_OUT_OF_MEMORY;
    }
    d->breakpoints[d->breakpoint_count].address = address;
    d->breakpoints[d->breakpoint_count].hw = hw;
    d->breakpoints[d->breakpoint_count].enabled = 1;
    ++d->breakpoint_count;
    return RETK_OK;
}

retk_status_t retk_bp_remove(retk_debugger_t *d, uint64_t address)
{
    size_t i;

    if (d == NULL || address == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < d->breakpoint_count; ++i) {
        if (d->breakpoints[i].address == address) {
            memmove(&d->breakpoints[i], &d->breakpoints[i + 1u],
                    (d->breakpoint_count - i - 1u) * sizeof(d->breakpoints[0]));
            --d->breakpoint_count;
            return RETK_OK;
        }
    }
    return RETK_E_NOT_FOUND;
}

retk_status_t retk_debug_bp_add(retk_debugger_t *d, uint64_t address, int hw)
{
    return retk_bp_add(d, address, hw);
}

retk_status_t retk_debug_bp_remove(retk_debugger_t *d, uint64_t address)
{
    return retk_bp_remove(d, address);
}

size_t retk_bp_count(const retk_debugger_t *d)
{
    return d == NULL ? 0u : d->breakpoint_count;
}
