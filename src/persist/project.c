/* SPDX-License-Identifier: Apache-2.0 */
#include "core/internal.h"

/*
 * Persistence ships in phase 5 (ADR 0003). Until then every entry point
 * fails closed with a stable status so callers never see a half database.
 */

retk_status_t retk_project_create(retk_context_t *ctx, const char *path,
                                  retk_project_t **out)
{
    if (ctx == NULL || path == NULL || path[0] == '\0' || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "project create requires a context and a path");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    retk_error_set(RETK_E_UNSUPPORTED,
                   "project persistence is not available in this build (M5)");
    return RETK_E_UNSUPPORTED;
}

retk_status_t retk_project_open(retk_context_t *ctx, const char *path,
                                retk_project_t **out)
{
    if (ctx == NULL || path == NULL || path[0] == '\0' || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "project open requires a context and a path");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    retk_error_set(RETK_E_UNSUPPORTED,
                   "project persistence is not available in this build (M5)");
    return RETK_E_UNSUPPORTED;
}

void retk_project_close(retk_project_t *project)
{
    (void)project;
}

const char *retk_project_path(const retk_project_t *project)
{
    (void)project;
    return NULL;
}
