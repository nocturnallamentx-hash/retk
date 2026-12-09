#include "internal/debug_internal.h"

#include <string.h>

retk_status_t retk_debug_event_push(retk_debugger_t *d,
                                    const retk_debug_event_t *ev)
{
    size_t index;

    if (d == NULL || ev == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (d->event_count >= RETK_DEBUG_MAX_EVENTS) {
        return RETK_E_OUT_OF_MEMORY;
    }
    index = (d->event_head + d->event_count) % RETK_DEBUG_MAX_EVENTS;
    d->events[index] = *ev;
    ++d->event_count;
    return RETK_OK;
}

retk_status_t retk_debug_event_pop(retk_debugger_t *d,
                                   retk_debug_event_t *ev)
{
    if (d == NULL || ev == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (d->event_count == 0u) {
        return RETK_E_NOT_FOUND;
    }
    *ev = d->events[d->event_head];
    d->event_head = (d->event_head + 1u) % RETK_DEBUG_MAX_EVENTS;
    --d->event_count;
    return RETK_OK;
}
