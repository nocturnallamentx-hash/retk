/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <string.h>

#include "cli/cli.h"
#include "core/internal.h"

static void retk_cli_log_sink(void *user, retk_log_level_t level,
                              const char *message)
{
    (void)user;
    (void)fprintf(stderr, "retk: %s: %s\n", retk_log_level_string(level),
                  message);
}

int main(int argc, char **argv)
{
    retk_cli_t cli;
    retk_config_t config;
    retk_context_t *ctx = NULL;
    retk_status_t status;
    int arg = 1;
    int exit_code = RETK_EXIT_OK;
    const char *command;

    if (argc < 2) {
        retk_cli_usage(stdout);
        return RETK_EXIT_OK;
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        retk_cli_usage(stdout);
        return RETK_EXIT_OK;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0) {
        (void)printf("retk %s (abi %s)\n", retk_version_string(),
                     RETK_ABI_VERSION);
        return RETK_EXIT_OK;
    }

    command = argv[arg];
    arg++;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);

    status = retk_initialize(&config, &ctx);
    if (status != RETK_OK) {
        return retk_cli_fail("initialize");
    }
    retk_log_set_sink(ctx, retk_cli_log_sink, NULL);
    cli.ctx = ctx;

    if (strcmp(command, "caps") == 0) {
        if (arg != argc) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "caps takes no arguments");
            exit_code = retk_cli_fail("caps");
        } else {
            exit_code = retk_cmd_caps(&cli);
        }
    } else if (strcmp(command, "disasm") == 0) {
        exit_code = retk_cmd_disasm(&cli, argc - arg, &argv[arg]);
    } else if (strcmp(command, "emulate") == 0) {
        exit_code = retk_cmd_emulate(&cli, argc - arg, &argv[arg]);
    } else if (strcmp(command, "entropy") == 0) {
        exit_code = retk_cmd_entropy(&cli, argc - arg, &argv[arg]);
    } else if (strcmp(command, "assemble") == 0) {
        exit_code = retk_cmd_assemble(&cli, argc - arg, &argv[arg]);
    } else if (strcmp(command, "info") == 0 ||
               strcmp(command, "sections") == 0 ||
               strcmp(command, "symbols") == 0 ||
               strcmp(command, "imports") == 0 ||
               strcmp(command, "strings") == 0) {
        exit_code = retk_cmd_inspect(&cli, command, argc - arg, &argv[arg]);
    } else if (strcmp(command, "analyze") == 0) {
        exit_code = retk_cmd_analyze(&cli, argc - arg, &argv[arg]);
    } else if (strcmp(command, "xrefs") == 0) {
        exit_code = retk_cmd_xrefs(&cli, argc - arg, &argv[arg]);
    } else if (strcmp(command, "project") == 0) {
        exit_code = retk_cmd_project(&cli, argc - arg, &argv[arg]);
    } else if (strcmp(command, "mcp") == 0) {
        exit_code = retk_cmd_mcp(&cli, argc - arg, &argv[arg]);
    } else {
        (void)fprintf(stderr, "retk: unknown command '%s'\n", command);
        retk_cli_usage(stderr);
        exit_code = RETK_EXIT_USAGE;
    }

    retk_shutdown(ctx);
    return exit_code;
}
