/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/cli.h"
#include "core/internal.h"

static int retk_parse_count(const char *text, size_t *out)
{
    char *end = NULL;
    unsigned long value;

    if (text == NULL || out == NULL) {
        return 0;
    }
    value = strtoul(text, &end, 10);
    if (end == text || *end != '\0' || value == 0 || value > 65536ul) {
        return 0;
    }
    *out = (size_t)value;
    return 1;
}

int retk_cmd_disasm(retk_cli_t *cli, int argc, char **argv)
{
    const char *path = NULL;
    size_t count = 32;
    size_t requested;
    retk_binary_t *binary = NULL;
    retk_insn_t *insns = NULL;
    size_t insn_count = 0;
    size_t index;
    int arg = 0;
    retk_status_t status;

    while (arg < argc) {
        if (strcmp(argv[arg], "--count") == 0) {
            if (arg + 1 >= argc || !retk_parse_count(argv[arg + 1], &count)) {
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "--count expects 1..65536");
                return retk_cli_fail("disasm");
            }
            arg += 2;
            continue;
        }
        if (path != NULL) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "disasm accepts exactly one binary path");
            return retk_cli_fail("disasm");
        }
        path = argv[arg];
        arg++;
    }

    if (path == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "missing binary path");
        return retk_cli_fail("disasm");
    }

    status = retk_binary_open(cli->ctx, path, &binary);
    if (status != RETK_OK) {
        return retk_cli_fail("disasm");
    }

    {
        uint64_t entry = 0;

        status = retk_binary_entry(binary, &entry);
        if (status != RETK_OK) {
            retk_binary_close(binary);
            return retk_cli_fail("disasm");
        }

        requested = count;
        status = retk_disasm_range(cli->ctx, binary, entry, requested, &insns,
                                   &insn_count);
    }

    if (status != RETK_OK) {
        retk_binary_close(binary);
        return retk_cli_fail("disasm");
    }

    for (index = 0; index < insn_count; index++) {
        const retk_insn_t *insn = &insns[index];
        char bytes[3 * 16 + 1];
        size_t byte_index;
        size_t offset = 0;

        for (byte_index = 0;
             byte_index < insn->size && byte_index < sizeof(insn->raw);
             byte_index++) {
            offset += (size_t)snprintf(bytes + offset, sizeof(bytes) - offset,
                                       "%02x", insn->raw[byte_index]);
        }
        (void)printf("0x%016llx  %-47s  op=%u\n",
                     (unsigned long long)insn->address, bytes,
                     (unsigned)insn->opcode);
    }

    retk_disasm_free(insns, insn_count);
    retk_binary_close(binary);
    return RETK_EXIT_OK;
}
