/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_POOL_INTERNAL_H
#define RETK_POOL_INTERNAL_H

#include "core/internal.h"
#include "jobs/job.h"

struct retk_pool {
    retk_context_t *ctx;

    retk_mutex_t lock;
    retk_cond_t  work;
    retk_job_t  *head;
    retk_job_t  *tail;
    size_t       queued;

    retk_thread_t *threads;
    uint32_t       worker_count;
    int            shutdown;
    uint64_t       next_id;
};

void        retk_pool_push_locked(struct retk_pool *pool, retk_job_t *job);
retk_job_t *retk_pool_pop_locked(struct retk_pool *pool);
void        retk_pool_worker(void *user);
void        retk_job_destroy(retk_job_t *job);

#endif /* RETK_POOL_INTERNAL_H */
