/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_EVENT_H
#define RETK_EVENT_H

#include <stddef.h>
#include <stdint.h>

#include "retk/log.h"
#include "retk/status.h"
#include "retk/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    RETK_EVENT_NONE = 0,
    RETK_EVENT_JOB_FINISHED,
    RETK_EVENT_LOG,
    RETK_EVENT_BINARY_OPENED
} retk_event_type_t;

/* Payload for RETK_EVENT_JOB_FINISHED. */
typedef struct {
    uint64_t      job_id;
    retk_status_t status;
} retk_job_event_t;

/* Payload for RETK_EVENT_LOG; message is NUL-terminated and borrowed. */
typedef struct {
    retk_log_level_t level;
    const char      *message;
} retk_log_event_t;

typedef struct {
    retk_event_type_t type;
    uint64_t          timestamp_ns;
    const void       *payload;
    size_t            payload_size;
} retk_event_t;

typedef void (*retk_event_fn)(void *user, const retk_event_t *event);
typedef uint64_t retk_subscription_t;

retk_status_t retk_event_subscribe(retk_context_t *ctx,
                                   retk_event_type_t type, retk_event_fn fn,
                                   void *user, retk_subscription_t *out);
retk_status_t retk_event_unsubscribe(retk_context_t *ctx,
                                     retk_subscription_t subscription);

#ifdef __cplusplus
}
#endif

#endif /* RETK_EVENT_H */
