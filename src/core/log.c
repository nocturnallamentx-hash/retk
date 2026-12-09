/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>

#include "core/internal.h"

static const char *const retk_log_names[] = {"trace", "debug", "info", "warn",
                                             "error"};

const char *retk_log_level_string(retk_log_level_t level)
{
    if (level < RETK_LOG_TRACE || level > RETK_LOG_ERROR) {
        return "unknown";
    }
    return retk_log_names[level];
}

retk_status_t retk_log_set_sink(retk_context_t *ctx, retk_log_sink_fn sink,
                                void *user)
{
    if (ctx == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }

    retk_mutex_lock(&ctx->lock);
    ctx->log.sink = sink;
    ctx->log.user = user;
    retk_mutex_unlock(&ctx->lock);
    return RETK_OK;
}

retk_status_t retk_log_set_level(retk_context_t *ctx, retk_log_level_t level)
{
    if (ctx == NULL || level < RETK_LOG_TRACE || level > RETK_LOG_ERROR) {
        return RETK_E_INVALID_ARGUMENT;
    }

    retk_mutex_lock(&ctx->lock);
    ctx->log.level = level;
    retk_mutex_unlock(&ctx->lock);
    return RETK_OK;
}

void retk_log_vemit(retk_context_t *ctx, retk_log_level_t level,
                    const char *fmt, va_list ap)
{
    char message[RETK_LOG_MESSAGE_MAX];
    retk_log_sink_fn sink = NULL;
    void *user = NULL;
    retk_log_level_t threshold = RETK_LOG_INFO;

    if (fmt == NULL) {
        return;
    }
    (void)vsnprintf(message, sizeof(message), fmt, ap);

    if (ctx != NULL) {
        retk_mutex_lock(&ctx->lock);
        sink = ctx->log.sink;
        user = ctx->log.user;
        threshold = ctx->log.level;
        retk_mutex_unlock(&ctx->lock);
    }

    if (level < threshold) {
        return;
    }

    if (sink != NULL) {
        sink(user, level, message);
    }

    if (ctx != NULL && ctx->events != NULL) {
        retk_log_event_t payload;
        retk_event_t event;

        payload.level = level;
        payload.message = message;
        event.type = RETK_EVENT_LOG;
        event.timestamp_ns = retk_now_ns();
        event.payload = &payload;
        event.payload_size = sizeof(payload);
        retk_event_bus_publish(ctx->events, &event);
    }
}

void retk_log_emit(retk_context_t *ctx, retk_log_level_t level,
                   const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    retk_log_vemit(ctx, level, fmt, ap);
    va_end(ap);
}
