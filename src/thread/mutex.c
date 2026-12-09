/* SPDX-License-Identifier: Apache-2.0 */
#include "thread/thread.h"

int retk_mutex_init(retk_mutex_t *mutex)
{
    if (mutex == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
#ifdef _WIN32
    InitializeCriticalSection(&mutex->cs);
    return RETK_OK;
#else
    return pthread_mutex_init(&mutex->handle, NULL) == 0 ? RETK_OK
                                                         : RETK_E_INTERNAL;
#endif
}

void retk_mutex_destroy(retk_mutex_t *mutex)
{
    if (mutex == NULL) {
        return;
    }
#ifdef _WIN32
    DeleteCriticalSection(&mutex->cs);
#else
    (void)pthread_mutex_destroy(&mutex->handle);
#endif
}

void retk_mutex_lock(retk_mutex_t *mutex)
{
#ifdef _WIN32
    EnterCriticalSection(&mutex->cs);
#else
    (void)pthread_mutex_lock(&mutex->handle);
#endif
}

void retk_mutex_unlock(retk_mutex_t *mutex)
{
#ifdef _WIN32
    LeaveCriticalSection(&mutex->cs);
#else
    (void)pthread_mutex_unlock(&mutex->handle);
#endif
}
