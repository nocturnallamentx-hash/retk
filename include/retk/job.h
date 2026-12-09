/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_JOB_H
#define RETK_JOB_H

#include <stdint.h>

#include "retk/status.h"
#include "retk/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*retk_job_fn)(void *user);

/*
 * Jobs are reference counted. submit() returns one reference; the caller
 * must release it with retk_job_release(). Waiting does not consume the
 * reference.
 */
retk_status_t retk_job_submit(retk_context_t *ctx, retk_job_fn fn, void *user,
                              retk_job_t **out);
retk_status_t retk_job_cancel(retk_job_t *job);

/*
 * Blocks until the job finishes. `timeout_ms` of UINT32_MAX waits forever.
 * Returns RETK_OK on completion, RETK_E_CANCELLED if cancelled before or
 * during execution, RETK_E_TIMEOUT if the deadline passed first.
 */
retk_status_t retk_job_wait(retk_job_t *job, uint32_t timeout_ms);
void          retk_job_release(retk_job_t *job);

/*
 * Cooperative cancellation check for the job body. Returns non-zero once
 * cancel was requested for the job running on this thread.
 */
int retk_job_cancelled(void);

#ifdef __cplusplus
}
#endif

#endif /* RETK_JOB_H */
