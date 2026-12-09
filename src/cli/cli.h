/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_CLI_H
#define RETK_CLI_H

#include <stdio.h>

#include "retk/retk.h"

#define RETK_EXIT_OK 0
#define RETK_EXIT_USAGE 1
#define RETK_EXIT_FAILURE 2

typedef struct {
    retk_context_t *ctx;
} retk_cli_t;

void retk_cli_usage(FILE *out);
int  retk_cli_fail(const char *command);
int  retk_cmd_caps(retk_cli_t *cli);
int  retk_cmd_disasm(retk_cli_t *cli, int argc, char **argv);
int  retk_cmd_assemble(retk_cli_t *cli, int argc, char **argv);
int  retk_cmd_emulate(retk_cli_t *cli, int argc, char **argv);
int  retk_cmd_entropy(retk_cli_t *cli, int argc, char **argv);
int  retk_cmd_inspect(retk_cli_t *cli, const char *command, int argc,
                      char **argv);
int  retk_cmd_analyze(retk_cli_t *cli, int argc, char **argv);
int  retk_cmd_xrefs(retk_cli_t *cli, int argc, char **argv);
int  retk_cmd_project(retk_cli_t *cli, int argc, char **argv);
int  retk_cmd_mcp(retk_cli_t *cli, int argc, char **argv);

#endif /* RETK_CLI_H */
