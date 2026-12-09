/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <string.h>

#include "cli/cli.h"
#include "retk/error.h"

void retk_cli_usage(FILE *out)
{
    (void)fprintf(out,
                  "retk %s - reverse engineering toolkit\n"
                  "usage:\n"
                  "  retk --version\n"
                  "  retk --help\n"
                  "  retk caps\n"
                  "  retk disasm <binary> [--va ADDRESS] [--count N]\n"
                  "  retk assemble <x86|x86_64|arm64|arm|thumb> <va> <assembly>\n"
                  "  retk emulate <x86|x86_64|arm64> <va> <hexbytes> [--count N] [--timeout-ms N]\n"
                  "  retk entropy <binary>\n"
                  "  retk info <binary> [--hash]\n"
                  "  retk sections <binary> [--offset N] [--limit N]\n"
                  "  retk symbols <binary> [--offset N] [--limit N] [--filter TEXT]\n"
                  "  retk imports <binary> [--offset N] [--limit N] [--filter TEXT]\n"
                  "  retk strings <binary> [--offset N] [--limit N] [--filter TEXT]\n"
                  "  retk analyze <binary> [--va ADDRESS] [--count N]\n"
                  "                 [--json <arquivo>]\n"
                  "  retk xrefs <binary> [--va ADDRESS] [--count N] [--json]\n"
                  "  retk project <create|open|status> [args]\n"
                  "  retk mcp serve\n"
                  "  retk mcp install [--client <id>] [--all] [--local]\n"
                  "                   [--dry-run] [--json] [--exec <path>]\n"
                  "  retk mcp status [--client <id>] [--local] [--json]\n",
                  retk_version_string());
}

int retk_cli_fail(const char *command)
{
    const retk_error_t *error = retk_last_error();

    if (error->message[0] != '\0') {
        (void)fprintf(stderr, "retk: %s: %s\n",
                      command != NULL ? command : "error", error->message);
    } else {
        (void)fprintf(stderr, "retk: %s: %s\n",
                      command != NULL ? command : "error",
                      retk_status_string(error->code));
    }
    if (error->has_address) {
        (void)fprintf(stderr, "retk: %s: at 0x%016llx\n",
                      command != NULL ? command : "error",
                      (unsigned long long)error->address);
    }
    return RETK_EXIT_FAILURE;
}
