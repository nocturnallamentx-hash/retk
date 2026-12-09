/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_CORE_INTERNAL_H
#define RETK_CORE_INTERNAL_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include "retk/retk.h"
#include "thread/thread.h"

#if defined(_MSC_VER)
#define RETK_THREAD_LOCAL __declspec(thread)
#else
#define RETK_THREAD_LOCAL _Thread_local
#endif

#define RETK_ARENA_BLOCK_SIZE 8192u
#define RETK_LOG_MESSAGE_MAX 512

/* ---------------------------------------------------------------- arena */

typedef struct retk_arena_block retk_arena_block_t;

struct retk_arena_block {
    retk_arena_block_t *next;
    size_t              used;
    size_t              size;
    unsigned char      *data;
};

typedef struct {
    retk_arena_block_t *head;
    size_t              block_size;
} retk_arena_t;

void  retk_arena_init(retk_arena_t *arena, size_t block_size);
void  retk_arena_destroy(retk_arena_t *arena);
void  retk_arena_reset(retk_arena_t *arena);
void *retk_arena_alloc(retk_arena_t *arena, size_t size, size_t alignment);
char *retk_arena_strdup(retk_arena_t *arena, const char *text);

/* --------------------------------------------------------------- errors */

void retk_error_set(retk_status_t code, const char *fmt, ...);
void retk_error_set_address(retk_status_t code, uint64_t address,
                            const char *fmt, ...);
void retk_error_vset(retk_status_t code, int has_address, uint64_t address,
                     const char *fmt, va_list ap);

/* ------------------------------------------------------------------ log */

typedef struct {
    retk_log_level_t level;
    retk_log_sink_fn sink;
    void            *user;
} retk_log_state_t;

struct retk_context {
    retk_config_t    config;
    retk_arena_t     arena;
    retk_mutex_t     lock;
    retk_log_state_t log;
    struct retk_pool *pool;
    struct retk_event_bus *events;
    int              shutting_down;
};

void retk_log_emit(retk_context_t *ctx, retk_log_level_t level,
                   const char *fmt, ...);
void retk_log_vemit(retk_context_t *ctx, retk_log_level_t level,
                    const char *fmt, va_list ap);

#define RETK_LOG(ctx, level, ...) \
    retk_log_emit((ctx), (level), __VA_ARGS__)

/* ----------------------------------------------------------------- time */

uint64_t retk_now_ns(void);
uint64_t retk_now_ms(void);

/* ------------------------------------------------------- backend bridge */

typedef struct {
    retk_status_t (*range)(retk_context_t *ctx, retk_binary_t *binary,
                           uint64_t va, size_t count, retk_insn_t **out,
                           size_t *out_count);
} retk_disasm_backend_t;

/*
 * Called by a disassembly backend during process setup, before any job is
 * submitted. The backend struct must have static storage duration.
 */
retk_status_t retk_internal_register_disasm(const retk_disasm_backend_t *backend);
void          retk_internal_unregister_disasm(const retk_disasm_backend_t *backend);

/*
 * Lane B bootstrap, called once by retk_initialize before the worker pool
 * exists. The core build links a no-op when no registration object can be
 * pulled from the static archive; otherwise the backend provides the only
 * definition and registers its vtable here.
 */
retk_status_t retk_lane_b_init(void);

/* ------------------------------------------------------------- event bus */

struct retk_event_bus *retk_event_bus_create(void);
void retk_event_bus_destroy(struct retk_event_bus *bus);
void retk_event_bus_publish(struct retk_event_bus *bus, const retk_event_t *event);

/* ------------------------------------------------------------- job pool */

struct retk_pool;

struct retk_pool *retk_pool_create(retk_context_t *ctx, uint32_t workers);
void              retk_pool_destroy(struct retk_pool *pool);
retk_status_t     retk_pool_submit(struct retk_pool *pool, retk_job_fn fn,
                                   void *user, retk_job_t **out);

/* ----------------------------------------------------------------- json */

#include "core/json_writer.h"

#endif /* RETK_CORE_INTERNAL_H */
