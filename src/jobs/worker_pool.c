/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>

#include "jobs/pool.h"

RETK_THREAD_LOCAL retk_job_t *retk_tls_current_job;

void retk_job_destroy(retk_job_t *job)
{
    if (job == NULL) {
        return;
    }
    retk_cond_destroy(&job->done);
    retk_mutex_destroy(&job->lock);
    free(job);
}

static void retk_job_publish_finished(retk_job_t *job, uint64_t id,
                                      retk_status_t status)
{
    retk_job_event_t payload;
    retk_event_t event;

    payload.job_id = id;
    payload.status = status;
    event.type = RETK_EVENT_JOB_FINISHED;
    event.timestamp_ns = retk_now_ns();
    event.payload = &payload;
    event.payload_size = sizeof(payload);
    retk_event_bus_publish(job->pool->ctx->events, &event);
}

static void retk_job_cancel_queued(retk_job_t *job)
{
    uint64_t id;
    int destroy;

    retk_mutex_lock(&job->lock);
    id = job->id;
    job->state = RETK_JOB_STATE_CANCELLED;
    job->cancel_requested = 1;
    retk_cond_broadcast(&job->done);
    retk_mutex_unlock(&job->lock);

    /* Publish while worker_active is still set. A waiter can wake on the
     * broadcast above, drop the caller's reference and reach
     * retk_job_release()'s destroy condition before this thread is done
     * with the job; clearing the flag first let it free the job out from
     * under the publish below. */
    retk_job_publish_finished(job, id, RETK_E_CANCELLED);

    retk_mutex_lock(&job->lock);
    job->worker_active = 0;
    destroy = job->refs == 0;
    retk_mutex_unlock(&job->lock);

    if (destroy) {
        retk_job_destroy(job);
    }
}

static void retk_job_finish(retk_job_t *job, int force_cancelled)
{
    uint64_t id;
    int cancelled;
    int destroy;

    retk_mutex_lock(&job->lock);
    cancelled = force_cancelled || job->cancel_requested;
    job->state = cancelled ? RETK_JOB_STATE_CANCELLED : RETK_JOB_STATE_DONE;
    id = job->id;
    retk_cond_broadcast(&job->done);
    retk_mutex_unlock(&job->lock);

    /* Same ordering as retk_job_cancel_queued(): the finish event goes out
     * before worker_active drops, so a waiter that returns from
     * retk_job_wait() and releases the job cannot destroy it mid-publish. */
    retk_job_publish_finished(job, id,
                              cancelled ? RETK_E_CANCELLED : RETK_OK);

    retk_mutex_lock(&job->lock);
    job->worker_active = 0;
    destroy = job->refs == 0;
    retk_mutex_unlock(&job->lock);

    if (destroy) {
        retk_job_destroy(job);
    }
}

static void retk_pool_execute(retk_job_t *job)
{
    retk_mutex_lock(&job->lock);
    if (job->state == RETK_JOB_STATE_CANCELLED) {
        retk_mutex_unlock(&job->lock);
        retk_job_cancel_queued(job);
        return;
    }
    job->state = RETK_JOB_STATE_RUNNING;
    retk_mutex_unlock(&job->lock);

    retk_tls_current_job = job;
    job->fn(job->user);
    retk_tls_current_job = NULL;

    retk_job_finish(job, 0);
}

void retk_pool_worker(void *user)
{
    struct retk_pool *pool = (struct retk_pool *)user;

    for (;;) {
        retk_job_t *job;

        retk_mutex_lock(&pool->lock);
        while (pool->head == NULL && !pool->shutdown) {
            (void)retk_cond_wait(&pool->work, &pool->lock);
        }
        if (pool->head == NULL) {
            retk_mutex_unlock(&pool->lock);
            break;
        }
        if (pool->shutdown) {
            /* Shutdown discards queued work: every pending job is finished as
             * cancelled, never executed, so teardown time stays bounded. */
            job = retk_pool_pop_locked(pool);
            retk_mutex_unlock(&pool->lock);
            if (job != NULL) {
                retk_job_cancel_queued(job);
            }
            continue;
        }
        job = retk_pool_pop_locked(pool);
        retk_mutex_unlock(&pool->lock);

        if (job != NULL) {
            retk_pool_execute(job);
        }
    }
}

retk_status_t retk_job_submit(retk_context_t *ctx, retk_job_fn fn, void *user,
                              retk_job_t **out)
{
    if (ctx == NULL || ctx->pool == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "job submit requires an initialized context");
        return RETK_E_INVALID_ARGUMENT;
    }
    return retk_pool_submit(ctx->pool, fn, user, out);
}

retk_status_t retk_pool_submit(struct retk_pool *pool, retk_job_fn fn,
                               void *user, retk_job_t **out)
{
    retk_job_t *job;

    if (pool == NULL || fn == NULL || out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;

    job = (retk_job_t *)calloc(1, sizeof(*job));
    if (job == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }

    if (retk_mutex_init(&job->lock) != RETK_OK) {
        free(job);
        return RETK_E_INTERNAL;
    }
    if (retk_cond_init(&job->done) != RETK_OK) {
        retk_mutex_destroy(&job->lock);
        free(job);
        return RETK_E_INTERNAL;
    }

    job->fn = fn;
    job->user = user;
    job->pool = pool;
    job->refs = 1;
    job->worker_active = 1;
    job->state = RETK_JOB_STATE_QUEUED;

    retk_mutex_lock(&pool->lock);
    if (pool->shutdown) {
        retk_mutex_unlock(&pool->lock);
        retk_job_destroy(job);
        retk_error_set(RETK_E_STATE, "job pool is shutting down");
        return RETK_E_STATE;
    }
    job->id = pool->next_id++;
    retk_pool_push_locked(pool, job);
    retk_cond_signal(&pool->work);
    retk_mutex_unlock(&pool->lock);

    *out = job;
    return RETK_OK;
}
