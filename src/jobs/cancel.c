/* SPDX-License-Identifier: Apache-2.0 */
#include "jobs/pool.h"

retk_status_t retk_job_cancel(retk_job_t *job)
{
    if (job == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }

    retk_mutex_lock(&job->lock);
    switch (job->state) {
    case RETK_JOB_STATE_QUEUED:
        job->state = RETK_JOB_STATE_CANCELLED;
        retk_cond_broadcast(&job->done);
        break;
    case RETK_JOB_STATE_RUNNING:
        job->cancel_requested = 1;
        break;
    default:
        break;
    }
    retk_mutex_unlock(&job->lock);
    return RETK_OK;
}

retk_status_t retk_job_wait(retk_job_t *job, uint32_t timeout_ms)
{
    retk_status_t result = RETK_OK;
    uint64_t deadline = 0;
    int use_deadline;

    if (job == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }

    use_deadline = timeout_ms != UINT32_MAX;
    if (use_deadline) {
        deadline = retk_now_ms() + timeout_ms;
    }

    retk_mutex_lock(&job->lock);
    for (;;) {
        uint64_t now;

        if (job->state == RETK_JOB_STATE_DONE) {
            break;
        }
        if (job->state == RETK_JOB_STATE_CANCELLED) {
            result = RETK_E_CANCELLED;
            break;
        }
        if (!use_deadline) {
            (void)retk_cond_wait(&job->done, &job->lock);
            continue;
        }

        now = retk_now_ms();
        if (now >= deadline) {
            result = RETK_E_TIMEOUT;
            break;
        }
        if (retk_cond_timedwait(&job->done, &job->lock,
                                (uint32_t)(deadline - now)) ==
            RETK_E_TIMEOUT) {
            result = RETK_E_TIMEOUT;
            break;
        }
    }
    retk_mutex_unlock(&job->lock);
    return result;
}

void retk_job_release(retk_job_t *job)
{
    int destroy;

    if (job == NULL) {
        return;
    }

    retk_mutex_lock(&job->lock);
    job->refs--;
    destroy = job->refs == 0 && !job->worker_active;
    retk_mutex_unlock(&job->lock);

    if (destroy) {
        retk_job_destroy(job);
    }
}

int retk_job_cancelled(void)
{
    retk_job_t *job = retk_tls_current_job;
    int cancelled;

    if (job == NULL) {
        return 0;
    }
    retk_mutex_lock(&job->lock);
    cancelled = job->cancel_requested;
    retk_mutex_unlock(&job->lock);
    return cancelled;
}
