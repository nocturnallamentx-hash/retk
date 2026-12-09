/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_H
#define RETK_H

#include <stdint.h>

#include "retk/binary.h"
#include "retk/assemble.h"
#include "retk/disasm.h"
#include "retk/emulator.h"
#include "retk/error.h"
#include "retk/event.h"
#include "retk/job.h"
#include "retk/log.h"
#include "retk/project.h"
#include "retk/status.h"
#include "retk/types.h"
#include "retk/version.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t    struct_size;   /* must equal sizeof(retk_config_t) */
    uint32_t    flags;         /* reserved, must be zero */
    const char *database_path; /* NULL selects an ephemeral project */
    uint32_t    worker_count;  /* 0 lets the library choose */
} retk_config_t;

/*
 * Creates the library context. `config` may be NULL for defaults.
 * Ownership: caller destroys with retk_shutdown().
 */
retk_status_t retk_initialize(const retk_config_t *config, retk_context_t **out);
void          retk_shutdown(retk_context_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* RETK_H */
