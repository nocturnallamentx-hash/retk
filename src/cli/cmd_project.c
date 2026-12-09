/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>

#include "cli/cli.h"
#include "core/internal.h"

int retk_cmd_project(retk_cli_t *cli, int argc, char **argv)
{
    retk_project_t *project = NULL;
    retk_status_t status;

    if (argc == 0 || argv[0] == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "project expects create, open or status");
        return retk_cli_fail("project");
    }

    if (strcmp(argv[0], "create") == 0) {
        if (argc != 2) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "project create expects a database path");
            return retk_cli_fail("project");
        }
        status = retk_project_create(cli->ctx, argv[1], &project);
    } else if (strcmp(argv[0], "open") == 0) {
        if (argc != 2) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "project open expects a database path");
            return retk_cli_fail("project");
        }
        status = retk_project_open(cli->ctx, argv[1], &project);
    } else if (strcmp(argv[0], "status") == 0) {
        retk_error_set(RETK_E_UNSUPPORTED,
                       "project persistence is not available in this build (M5)");
        return retk_cli_fail("project");
    } else {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "unknown project subcommand");
        return retk_cli_fail("project");
    }

    if (status != RETK_OK) {
        return retk_cli_fail("project");
    }

    retk_project_close(project);
    return RETK_EXIT_OK;
}
