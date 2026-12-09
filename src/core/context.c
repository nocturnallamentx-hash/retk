/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "core/internal.h"

static uint32_t retk_resolve_workers(retk_context_t *ctx, uint32_t requested)
{
    uint32_t cores;
    uint32_t workers;

    if (requested != 0) {
        /* Explicit requests are honored up to the 64-worker ceiling checked
         * by retk_initialize; no silent clamp. */
        return requested;
    }

    cores = retk_thread_count_hint();
    if (cores < 1) {
        cores = 1;
    }
    workers = cores > 8 ? 8 : cores;
    if (workers != cores) {
        RETK_LOG(ctx, RETK_LOG_INFO,
                 "automatic worker count clamped to %u (machine reports %u)",
                 workers, cores);
    }
    return workers;
}

retk_status_t retk_initialize(const retk_config_t *config, retk_context_t **out)
{
    retk_context_t *ctx;
    retk_config_t resolved;
    retk_status_t status;

    if (out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "out context is NULL");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;

    if (config != NULL) {
        if (config->struct_size != sizeof(retk_config_t)) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "config struct_size %u does not match %u",
                           config->struct_size, (unsigned)sizeof(retk_config_t));
            return RETK_E_INVALID_ARGUMENT;
        }
        if (config->flags != 0) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "config flags are reserved and must be zero");
            return RETK_E_INVALID_ARGUMENT;
        }
        resolved = *config;
    } else {
        memset(&resolved, 0, sizeof(resolved));
        resolved.struct_size = (uint32_t)sizeof(resolved);
    }

    if (resolved.worker_count > 64) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "worker_count above the supported limit");
        return RETK_E_INVALID_ARGUMENT;
    }
    if (resolved.database_path != NULL && resolved.database_path[0] == '\0') {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "database_path is empty");
        return RETK_E_INVALID_ARGUMENT;
    }

    ctx = (retk_context_t *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "context allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }

    retk_arena_init(&ctx->arena, RETK_ARENA_BLOCK_SIZE);
    ctx->log.level = RETK_LOG_INFO;

    status = (retk_status_t)retk_mutex_init(&ctx->lock);
    if (status != RETK_OK) {
        retk_arena_destroy(&ctx->arena);
        free(ctx);
        retk_error_set(RETK_E_INTERNAL, "context lock initialization failed");
        return RETK_E_INTERNAL;
    }

    ctx->events = retk_event_bus_create();
    if (ctx->events == NULL) {
        status = RETK_E_OUT_OF_MEMORY;
        goto fail;
    }

    ctx->config = resolved;
    if (resolved.database_path != NULL) {
        char *copy = retk_arena_strdup(&ctx->arena, resolved.database_path);

        if (copy == NULL) {
            status = RETK_E_OUT_OF_MEMORY;
            goto fail;
        }
        ctx->config.database_path = copy;
    }

    status = retk_lane_b_init();
    if (status != RETK_OK) {
        goto fail;
    }

    ctx->pool = retk_pool_create(
        ctx, retk_resolve_workers(ctx, resolved.worker_count));
    if (ctx->pool == NULL) {
        status = RETK_E_OUT_OF_MEMORY;
        goto fail;
    }

    *out = ctx;
    return RETK_OK;

fail:
    if (ctx->pool != NULL) {
        retk_pool_destroy(ctx->pool);
    }
    if (ctx->events != NULL) {
        retk_event_bus_destroy(ctx->events);
    }
    retk_mutex_destroy(&ctx->lock);
    retk_arena_destroy(&ctx->arena);
    free(ctx);
    retk_error_set(status, "context initialization failed");
    return status;
}

void retk_shutdown(retk_context_t *ctx)
{
    if (ctx == NULL) {
        return;
    }

    ctx->shutting_down = 1;
    if (ctx->pool != NULL) {
        retk_pool_destroy(ctx->pool);
        ctx->pool = NULL;
    }
    if (ctx->events != NULL) {
        retk_event_bus_destroy(ctx->events);
        ctx->events = NULL;
    }
    retk_mutex_destroy(&ctx->lock);
    retk_arena_destroy(&ctx->arena);
    free(ctx);
}
