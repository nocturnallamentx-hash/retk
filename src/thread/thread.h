/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_THREAD_H
#define RETK_THREAD_H

#include <stdint.h>

#include "retk/status.h"

#ifdef _WIN32
#include <windows.h>

typedef struct {
    CRITICAL_SECTION cs;
} retk_mutex_t;

typedef struct {
    CONDITION_VARIABLE cv;
} retk_cond_t;

typedef struct {
    HANDLE   handle;
    unsigned id;
} retk_thread_t;
#else
#include <pthread.h>

typedef struct {
    pthread_mutex_t handle;
} retk_mutex_t;

typedef struct {
    pthread_cond_t handle;
} retk_cond_t;

typedef struct {
    pthread_t handle;
} retk_thread_t;
#endif

int  retk_mutex_init(retk_mutex_t *mutex);
void retk_mutex_destroy(retk_mutex_t *mutex);
void retk_mutex_lock(retk_mutex_t *mutex);
void retk_mutex_unlock(retk_mutex_t *mutex);

int  retk_cond_init(retk_cond_t *cond);
void retk_cond_destroy(retk_cond_t *cond);
int  retk_cond_wait(retk_cond_t *cond, retk_mutex_t *mutex);
int  retk_cond_timedwait(retk_cond_t *cond, retk_mutex_t *mutex,
                         uint32_t timeout_ms);
void retk_cond_signal(retk_cond_t *cond);
void retk_cond_broadcast(retk_cond_t *cond);

typedef void (*retk_thread_fn)(void *user);

int  retk_thread_create(retk_thread_t *thread, retk_thread_fn fn, void *user);
int  retk_thread_join(retk_thread_t *thread);
void retk_thread_sleep_ms(uint32_t ms);
uint32_t retk_thread_count_hint(void);

#endif /* RETK_THREAD_H */
