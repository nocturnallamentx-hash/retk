/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_PROJECT_H
#define RETK_PROJECT_H

#include "retk/status.h"
#include "retk/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    RETK_PROJECT_EPHEMERAL = 0,
    RETK_PROJECT_SQLITE
} retk_project_kind_t;

/*
 * Creates or opens an analysis project. Opening the same database twice
 * serializes writers through SQLite; readers stay concurrent.
 *
 * Ownership: caller closes with retk_project_close().
 */
retk_status_t retk_project_create(retk_context_t *ctx, const char *path,
                                  retk_project_t **out);
retk_status_t retk_project_open(retk_context_t *ctx, const char *path,
                                retk_project_t **out);
void          retk_project_close(retk_project_t *project);
const char   *retk_project_path(const retk_project_t *project);

#ifdef __cplusplus
}
#endif

#endif /* RETK_PROJECT_H */
