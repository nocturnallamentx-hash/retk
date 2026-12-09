/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <time.h>

#include "thread/thread.h"

int retk_cond_init(retk_cond_t *cond)
{
    if (cond == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
#ifdef _WIN32
    InitializeConditionVariable(&cond->cv);
    return RETK_OK;
#else
    return pthread_cond_init(&cond->handle, NULL) == 0 ? RETK_OK
                                                       : RETK_E_INTERNAL;
#endif
}

void retk_cond_destroy(retk_cond_t *cond)
{
    if (cond == NULL) {
        return;
    }
#ifndef _WIN32
    (void)pthread_cond_destroy(&cond->handle);
#endif
}

int retk_cond_wait(retk_cond_t *cond, retk_mutex_t *mutex)
{
#ifdef _WIN32
    if (SleepConditionVariableCS(&cond->cv, &mutex->cs, INFINITE) == 0) {
        return RETK_E_INTERNAL;
    }
    return RETK_OK;
#else
    return pthread_cond_wait(&cond->handle, &mutex->handle) == 0
               ? RETK_OK
               : RETK_E_INTERNAL;
#endif
}

int retk_cond_timedwait(retk_cond_t *cond, retk_mutex_t *mutex,
                        uint32_t timeout_ms)
{
#ifdef _WIN32
    DWORD wait = SleepConditionVariableCS(&cond->cv, &mutex->cs, timeout_ms);
    if (wait != 0) {
        return RETK_OK;
    }
    return GetLastError() == ERROR_TIMEOUT ? RETK_E_TIMEOUT : RETK_E_INTERNAL;
#else
    struct timespec deadline;
    struct timespec now;

    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        return RETK_E_INTERNAL;
    }

    deadline.tv_sec = now.tv_sec + (time_t)(timeout_ms / 1000u);
    deadline.tv_nsec = now.tv_nsec + (long)(timeout_ms % 1000u) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }

    int rc = pthread_cond_timedwait(&cond->handle, &mutex->handle, &deadline);
    if (rc == 0) {
        return RETK_OK;
    }
    return rc == ETIMEDOUT ? RETK_E_TIMEOUT : RETK_E_INTERNAL;
#endif
}

void retk_cond_signal(retk_cond_t *cond)
{
#ifdef _WIN32
    WakeConditionVariable(&cond->cv);
#else
    (void)pthread_cond_signal(&cond->handle);
#endif
}

void retk_cond_broadcast(retk_cond_t *cond)
{
#ifdef _WIN32
    WakeAllConditionVariable(&cond->cv);
#else
    (void)pthread_cond_broadcast(&cond->handle);
#endif
}
