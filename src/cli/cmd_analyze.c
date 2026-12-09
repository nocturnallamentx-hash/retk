/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "agent/internal/agent_internal.h"
#include "cli/cli.h"
#include "core/internal.h"

#define RETK_ANALYZE_JSON_CAP (64u * 1024u)
#define RETK_ANALYZE_DEFAULT_COUNT 128u

static retk_status_t write_report(const char *path, const char *data,
                                  size_t size)
{
    FILE *file;
    size_t written;

    if (path == NULL) {
        if (fwrite(data, 1u, size, stdout) != size || fflush(stdout) != 0) {
            retk_error_set(RETK_E_IO, "analyze could not write its report");
            return RETK_E_IO;
        }
        return RETK_OK;
    }

    file = fopen(path, "wb");
    if (file == NULL) {
        retk_error_set(RETK_E_IO, "analyze could not open the report file");
        return RETK_E_IO;
    }
    written = fwrite(data, 1u, size, file);
    if (written != size) {
        (void)fclose(file);
        retk_error_set(RETK_E_IO, "analyze could not write the report file");
        return RETK_E_IO;
    }
    if (fclose(file) != 0) {
        retk_error_set(RETK_E_IO, "analyze could not write the report file");
        return RETK_E_IO;
    }
    return RETK_OK;
}

int retk_cmd_analyze(retk_cli_t *cli, int argc, char **argv)
{
    const char *path = NULL;
    const char *json_path = NULL;
    retk_binary_t *binary = NULL;
    char *buffer;
    size_t used = 0;
    int arg = 0;
    retk_status_t status;

    while (arg < argc) {
        if (strcmp(argv[arg], "--json") == 0) {
            if (arg + 1 >= argc || argv[arg + 1][0] == '\0') {
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "--json expects an output path");
                return retk_cli_fail("analyze");
            }
            json_path = argv[arg + 1];
            arg += 2;
            continue;
        }
        if (path != NULL) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "analyze accepts exactly one binary path");
            return retk_cli_fail("analyze");
        }
        path = argv[arg];
        arg++;
    }

    if (path == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "missing binary path");
        return retk_cli_fail("analyze");
    }

    status = retk_binary_open(cli->ctx, path, &binary);
    if (status != RETK_OK) {
        return retk_cli_fail("analyze");
    }

    buffer = (char *)malloc(RETK_ANALYZE_JSON_CAP);
    if (buffer == NULL) {
        retk_binary_close(binary);
        retk_error_set(RETK_E_OUT_OF_MEMORY, "analyze buffer allocation failed");
        return retk_cli_fail("analyze");
    }

    status = retk_lane_b_analyze_json(cli->ctx, binary, 0u,
                                      RETK_ANALYZE_DEFAULT_COUNT, buffer,
                                      RETK_ANALYZE_JSON_CAP, &used);
    if (status == RETK_OK) {
        status = write_report(json_path, buffer, used);
    }

    free(buffer);
    retk_binary_close(binary);
    if (status != RETK_OK) {
        return retk_cli_fail("analyze");
    }
    return RETK_EXIT_OK;
}
