/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "core/internal.h"

#define RETK_MAX_SUBSCRIBERS 64

typedef struct {
    uint64_t         id;
    retk_event_type_t type;
    retk_event_fn     fn;
    void             *user;
    int               active;
} retk_subscriber_t;

struct retk_event_bus {
    retk_mutex_t      lock;
    retk_subscriber_t subscribers[RETK_MAX_SUBSCRIBERS];
    uint64_t          next_id;
};

struct retk_event_bus *retk_event_bus_create(void)
{
    struct retk_event_bus *bus = (struct retk_event_bus *)calloc(1, sizeof(*bus));

    if (bus == NULL) {
        return NULL;
    }
    if (retk_mutex_init(&bus->lock) != RETK_OK) {
        free(bus);
        return NULL;
    }
    bus->next_id = 1;
    return bus;
}

void retk_event_bus_destroy(struct retk_event_bus *bus)
{
    if (bus == NULL) {
        return;
    }
    retk_mutex_destroy(&bus->lock);
    free(bus);
}

void retk_event_bus_publish(struct retk_event_bus *bus, const retk_event_t *event)
{
    retk_subscriber_t snapshot[RETK_MAX_SUBSCRIBERS];
    size_t count = 0;
    size_t index;

    if (bus == NULL || event == NULL || event->type == RETK_EVENT_NONE) {
        return;
    }

    retk_mutex_lock(&bus->lock);
    for (index = 0; index < RETK_MAX_SUBSCRIBERS; index++) {
        if (bus->subscribers[index].active &&
            bus->subscribers[index].type == event->type) {
            snapshot[count++] = bus->subscribers[index];
        }
    }
    retk_mutex_unlock(&bus->lock);

    for (index = 0; index < count; index++) {
        snapshot[index].fn(snapshot[index].user, event);
    }
}

retk_status_t retk_event_subscribe(retk_context_t *ctx, retk_event_type_t type,
                                   retk_event_fn fn, void *user,
                                   retk_subscription_t *out)
{
    size_t index;
    retk_subscription_t id = 0;

    if (ctx == NULL || fn == NULL || out == NULL ||
        type == RETK_EVENT_NONE) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = 0;

    retk_mutex_lock(&ctx->events->lock);
    for (index = 0; index < RETK_MAX_SUBSCRIBERS; index++) {
        retk_subscriber_t *slot = &ctx->events->subscribers[index];

        if (!slot->active) {
            slot->active = 1;
            slot->type = type;
            slot->fn = fn;
            slot->user = user;
            slot->id = ctx->events->next_id++;
            id = slot->id;
            break;
        }
    }
    retk_mutex_unlock(&ctx->events->lock);

    if (id == 0) {
        retk_error_set(RETK_E_STATE, "subscriber table is full");
        return RETK_E_STATE;
    }
    *out = id;
    return RETK_OK;
}

retk_status_t retk_event_unsubscribe(retk_context_t *ctx,
                                     retk_subscription_t subscription)
{
    size_t index;
    int found = 0;

    if (ctx == NULL || subscription == 0) {
        return RETK_E_INVALID_ARGUMENT;
    }

    retk_mutex_lock(&ctx->events->lock);
    for (index = 0; index < RETK_MAX_SUBSCRIBERS; index++) {
        retk_subscriber_t *slot = &ctx->events->subscribers[index];

        if (slot->active && slot->id == subscription) {
            memset(slot, 0, sizeof(*slot));
            found = 1;
            break;
        }
    }
    retk_mutex_unlock(&ctx->events->lock);

    if (!found) {
        retk_error_set(RETK_E_NOT_FOUND, "unknown subscription id");
        return RETK_E_NOT_FOUND;
    }
    return RETK_OK;
}
