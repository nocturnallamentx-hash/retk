/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_LOG_H
#define RETK_LOG_H

#include "retk/status.h"
#include "retk/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    RETK_LOG_TRACE = 0,
    RETK_LOG_DEBUG,
    RETK_LOG_INFO,
    RETK_LOG_WARN,
    RETK_LOG_ERROR
} retk_log_level_t;

/*
 * Sink receives a NUL-terminated message valid only for the duration of the
 * call. The sink runs on whichever thread logged; it must be cheap and must
 * not call back into the library.
 */
typedef void (*retk_log_sink_fn)(void *user, retk_log_level_t level,
                                 const char *message);

retk_status_t retk_log_set_sink(retk_context_t *ctx, retk_log_sink_fn sink,
                                void *user);
retk_status_t retk_log_set_level(retk_context_t *ctx, retk_log_level_t level);
const char   *retk_log_level_string(retk_log_level_t level);

#ifdef __cplusplus
}
#endif

#endif /* RETK_LOG_H */
