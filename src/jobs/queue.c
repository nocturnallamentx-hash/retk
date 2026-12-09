/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>

#include "jobs/pool.h"

void retk_pool_push_locked(struct retk_pool *pool, retk_job_t *job)
{
    job->next = NULL;
    if (pool->tail == NULL) {
        pool->head = job;
    } else {
        pool->tail->next = job;
    }
    pool->tail = job;
    pool->queued++;
}

retk_job_t *retk_pool_pop_locked(struct retk_pool *pool)
{
    retk_job_t *job = pool->head;

    if (job == NULL) {
        return NULL;
    }
    pool->head = job->next;
    if (pool->head == NULL) {
        pool->tail = NULL;
    }
    job->next = NULL;
    pool->queued--;
    return job;
}

struct retk_pool *retk_pool_create(retk_context_t *ctx, uint32_t workers)
{
    struct retk_pool *pool;
    uint32_t index;

    if (ctx == NULL || workers == 0 || workers > 64) {
        return NULL;
    }

    pool = (struct retk_pool *)calloc(1, sizeof(*pool));
    if (pool == NULL) {
        return NULL;
    }
    pool->ctx = ctx;
    pool->worker_count = workers;
    pool->next_id = 1;

    if (retk_mutex_init(&pool->lock) != RETK_OK) {
        free(pool);
        return NULL;
    }
    if (retk_cond_init(&pool->work) != RETK_OK) {
        retk_mutex_destroy(&pool->lock);
        free(pool);
        return NULL;
    }

    pool->threads = (retk_thread_t *)calloc(workers, sizeof(*pool->threads));
    if (pool->threads == NULL) {
        retk_cond_destroy(&pool->work);
        retk_mutex_destroy(&pool->lock);
        free(pool);
        return NULL;
    }

    for (index = 0; index < workers; index++) {
        if (retk_thread_create(&pool->threads[index], retk_pool_worker, pool) !=
            RETK_OK) {
            uint32_t created;

            retk_mutex_lock(&pool->lock);
            pool->shutdown = 1;
            retk_cond_broadcast(&pool->work);
            retk_mutex_unlock(&pool->lock);

            for (created = 0; created < index; created++) {
                (void)retk_thread_join(&pool->threads[created]);
            }
            free(pool->threads);
            retk_cond_destroy(&pool->work);
            retk_mutex_destroy(&pool->lock);
            free(pool);
            return NULL;
        }
    }

    return pool;
}

void retk_pool_destroy(struct retk_pool *pool)
{
    uint32_t index;

    if (pool == NULL) {
        return;
    }

    retk_mutex_lock(&pool->lock);
    pool->shutdown = 1;
    retk_cond_broadcast(&pool->work);
    retk_mutex_unlock(&pool->lock);

    for (index = 0; index < pool->worker_count; index++) {
        (void)retk_thread_join(&pool->threads[index]);
    }

    free(pool->threads);
    retk_cond_destroy(&pool->work);
    retk_mutex_destroy(&pool->lock);
    free(pool);
}
