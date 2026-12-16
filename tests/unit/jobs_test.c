/* SPDX-License-Identifier: Apache-2.0 */
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

#include "core/internal.h"
#include "test.h"

#define RETK_TEST_JOB_COUNT 64

static _Atomic int retk_test_counter;
static _Atomic int retk_test_log_events;

static void retk_test_increment(void *user)
{
    (void)user;
    atomic_fetch_add(&retk_test_counter, 1);
}

static void retk_test_sleep(void *user)
{
    const uint32_t *delay = (const uint32_t *)user;

    retk_thread_sleep_ms(*delay);
}

static void retk_test_mark(void *user)
{
    int *flag = (int *)user;

    *flag = 1;
}

/*
 * The job API hands the worker a void *, and a pointer to an atomic would
 * have to drop its _Atomic qualifier on the way in: MSVC reports the
 * implicit conversion as C4090, and the explicit cast that silences MSVC is
 * rejected by gcc's -Wcast-qual. Wrapping the atomic in a struct keeps the
 * outer pointer unqualified, so neither compiler has a qualifier to
 * complain about.
 */
typedef struct {
    _Atomic int value;
} retk_test_ticks_t;

static void retk_test_cooperative(void *user)
{
    retk_test_ticks_t *ticks = (retk_test_ticks_t *)user;
    int index;

    for (index = 0; index < 4000; index++) {
        if (retk_job_cancelled()) {
            return;
        }
        atomic_fetch_add(&ticks->value, 1);
        retk_thread_sleep_ms(1);
    }
}

static void retk_test_on_log(void *user, const retk_event_t *event)
{
    (void)user;
    (void)event;
    atomic_fetch_add(&retk_test_log_events, 1);
}

static retk_context_t *retk_test_context(uint32_t workers)
{
    retk_config_t config;
    retk_context_t *ctx = NULL;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.worker_count = workers;

    RETK_CHECK(retk_initialize(&config, &ctx) == RETK_OK);
    return ctx;
}

int main(void)
{
    retk_context_t *ctx;
    retk_job_t *jobs[RETK_TEST_JOB_COUNT];
    retk_subscription_t log_subscription = 0;
    int index;

    /* Burst of independent jobs must all run exactly once. */
    ctx = retk_test_context(4);
    RETK_REQUIRE(ctx != NULL);

    atomic_store(&retk_test_counter, 0);
    memset(jobs, 0, sizeof(jobs));
    for (index = 0; index < RETK_TEST_JOB_COUNT; index++) {
        RETK_REQUIRE(retk_job_submit(ctx, retk_test_increment, NULL,
                                    &jobs[index]) == RETK_OK);
    }
    for (index = 0; index < RETK_TEST_JOB_COUNT; index++) {
        RETK_CHECK(retk_job_wait(jobs[index], UINT32_MAX) == RETK_OK);
        retk_job_release(jobs[index]);
    }
    RETK_CHECK(atomic_load(&retk_test_counter) == RETK_TEST_JOB_COUNT);

    /* Log entries reach subscribers synchronously. */
    atomic_store(&retk_test_log_events, 0);
    RETK_REQUIRE(retk_event_subscribe(ctx, RETK_EVENT_LOG, retk_test_on_log,
                                      NULL, &log_subscription) == RETK_OK);
    retk_log_emit(ctx, RETK_LOG_INFO, "event check %d", 42);
    RETK_CHECK(atomic_load(&retk_test_log_events) == 1);
    RETK_CHECK(retk_event_unsubscribe(ctx, log_subscription) == RETK_OK);
    retk_log_emit(ctx, RETK_LOG_INFO, "event check after unsubscribe");
    RETK_CHECK(atomic_load(&retk_test_log_events) == 1);

    retk_shutdown(ctx);

    /* Queued cancellation never runs the body. */
    ctx = retk_test_context(1);
    RETK_REQUIRE(ctx != NULL);
    {
        uint32_t delay = 150;
        int marker = 0;
        retk_job_t *first = NULL;
        retk_job_t *second = NULL;

        RETK_REQUIRE(retk_job_submit(ctx, retk_test_sleep, &delay, &first) ==
                     RETK_OK);
        RETK_REQUIRE(retk_job_submit(ctx, retk_test_mark, &marker, &second) ==
                     RETK_OK);
        RETK_CHECK(retk_job_cancel(second) == RETK_OK);
        RETK_CHECK(retk_job_wait(second, 1000) == RETK_E_CANCELLED);
        RETK_CHECK(retk_job_wait(first, UINT32_MAX) == RETK_OK);
        RETK_CHECK(marker == 0);
        retk_job_release(second);
        retk_job_release(first);
    }

    /* Running jobs observe cooperative cancellation. */
    {
        retk_test_ticks_t ticks;
        int observed = 0;
        retk_job_t *job = NULL;

        atomic_init(&ticks.value, 0);
        RETK_REQUIRE(retk_job_submit(ctx, retk_test_cooperative, &ticks,
                                     &job) == RETK_OK);
        for (index = 0; index < 2000; index++) {
            if (atomic_load(&ticks.value) > 0) {
                observed = 1;
                break;
            }
            retk_thread_sleep_ms(1);
        }
        RETK_CHECK(observed);
        RETK_CHECK(retk_job_cancel(job) == RETK_OK);
        RETK_CHECK(retk_job_wait(job, 2000) == RETK_E_CANCELLED);
        retk_job_release(job);
    }

    /* Timeout is reported without consuming the job. */
    {
        uint32_t delay = 120;
        retk_job_t *job = NULL;

        RETK_REQUIRE(retk_job_submit(ctx, retk_test_sleep, &delay, &job) ==
                     RETK_OK);
        RETK_CHECK(retk_job_wait(job, 5) == RETK_E_TIMEOUT);
        RETK_CHECK(retk_job_wait(job, UINT32_MAX) == RETK_OK);
        retk_job_release(job);
    }

    RETK_CHECK(retk_job_cancelled() == 0);
    retk_shutdown(ctx);

    RETK_TEST_END();
}
