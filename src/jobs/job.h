/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_JOB_INTERNAL_H
#define RETK_JOB_INTERNAL_H

#include <stdint.h>

#include "core/internal.h"

typedef enum {
    RETK_JOB_STATE_QUEUED = 0,
    RETK_JOB_STATE_RUNNING,
    RETK_JOB_STATE_DONE,
    RETK_JOB_STATE_CANCELLED
} retk_job_state_t;

struct retk_job {
    struct retk_job *next;
    retk_job_fn      fn;
    void            *user;
    struct retk_pool *pool;

    retk_mutex_t lock;
    retk_cond_t  done;
    uint64_t     id;

    int state;
    int cancel_requested;
    int refs;
    int worker_active;
};

extern RETK_THREAD_LOCAL retk_job_t *retk_tls_current_job;

#endif /* RETK_JOB_INTERNAL_H */
