/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>

#include "thread/thread.h"

#ifdef _WIN32
#include <process.h>

typedef struct {
    retk_thread_fn fn;
    void          *user;
} retk_thread_thunk_t;

static unsigned __stdcall retk_thread_trampoline(void *arg)
{
    retk_thread_thunk_t *thunk = (retk_thread_thunk_t *)arg;
    retk_thread_fn fn = thunk->fn;
    void *user = thunk->user;

    free(thunk);
    fn(user);
    return 0;
}

int retk_thread_create(retk_thread_t *thread, retk_thread_fn fn, void *user)
{
    retk_thread_thunk_t *thunk;
    uintptr_t handle;

    if (thread == NULL || fn == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }

    thunk = (retk_thread_thunk_t *)malloc(sizeof(*thunk));
    if (thunk == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    thunk->fn = fn;
    thunk->user = user;

    handle = _beginthreadex(NULL, 0, retk_thread_trampoline, thunk, 0,
                            &thread->id);
    if (handle == 0) {
        free(thunk);
        return RETK_E_INTERNAL;
    }
    thread->handle = (HANDLE)handle;
    return RETK_OK;
}

int retk_thread_join(retk_thread_t *thread)
{
    if (thread == NULL || thread->handle == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    (void)WaitForSingleObject(thread->handle, INFINITE);
    CloseHandle(thread->handle);
    thread->handle = NULL;
    return RETK_OK;
}

void retk_thread_sleep_ms(uint32_t ms)
{
    Sleep(ms);
}

uint32_t retk_thread_count_hint(void)
{
    DWORD count = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    return count == 0 ? 1u : (uint32_t)count;
}
#else
#include <errno.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    retk_thread_fn fn;
    void          *user;
} retk_thread_thunk_t;

static void *retk_thread_trampoline(void *arg)
{
    retk_thread_thunk_t *thunk = (retk_thread_thunk_t *)arg;
    retk_thread_fn fn = thunk->fn;
    void *user = thunk->user;

    free(thunk);
    fn(user);
    return NULL;
}

int retk_thread_create(retk_thread_t *thread, retk_thread_fn fn, void *user)
{
    retk_thread_thunk_t *thunk;

    if (thread == NULL || fn == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }

    thunk = (retk_thread_thunk_t *)malloc(sizeof(*thunk));
    if (thunk == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    thunk->fn = fn;
    thunk->user = user;

    if (pthread_create(&thread->handle, NULL, retk_thread_trampoline, thunk) !=
        0) {
        free(thunk);
        return RETK_E_INTERNAL;
    }
    return RETK_OK;
}

int retk_thread_join(retk_thread_t *thread)
{
    if (thread == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    return pthread_join(thread->handle, NULL) == 0 ? RETK_OK : RETK_E_INTERNAL;
}

void retk_thread_sleep_ms(uint32_t ms)
{
    struct timespec delay;

    delay.tv_sec = (time_t)(ms / 1000u);
    delay.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
        /* Resume the remaining interval after a signal. */
    }
}

uint32_t retk_thread_count_hint(void)
{
    long count = sysconf(_SC_NPROCESSORS_ONLN);
    return count <= 0 ? 1u : (uint32_t)count;
}
#endif
