/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_TYPES_H
#define RETK_TYPES_H

/*
 * Opaque handles handed out by the public API. Definitions live in the
 * implementation; callers only ever see pointers to incomplete types.
 */
typedef struct retk_context  retk_context_t;
typedef struct retk_binary   retk_binary_t;
typedef struct retk_job      retk_job_t;
typedef struct retk_project  retk_project_t;
typedef struct retk_emulator retk_emulator_t;

#endif /* RETK_TYPES_H */
