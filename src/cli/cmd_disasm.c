/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/cli.h"
#include "core/internal.h"

#define RETK_CLI_DISASM_MAX RETK_DISASM_MAX_INSNS

static int retk_parse_count(const char *text, size_t *out)
{
    char *end = NULL;
    unsigned long value;

    if (text == NULL || out == NULL) {
        return 0;
    }
    value = strtoul(text, &end, 10);
    if (end == text || *end != '\0' || value == 0 ||
        value > RETK_CLI_DISASM_MAX) {
        return 0;
    }
    *out = (size_t)value;
    return 1;
}

static int retk_parse_va(const char *text, uint64_t *out)
{
    char *end = NULL;
    unsigned long long value;

    if (text == NULL || out == NULL || text[0] == '-' || text[0] == '\0') {
        return 0;
    }
    errno = 0;
    value = strtoull(text, &end, 0);
    if (errno == ERANGE || end == text || *end != '\0') {
        return 0;
    }
    *out = (uint64_t)value;
    return 1;
}

int retk_cmd_disasm(retk_cli_t *cli, int argc, char **argv)
{
    const char *path = NULL;
    size_t count = 32u;
    size_t requested;
    uint64_t address = 0u;
    int has_address = 0;
    retk_binary_t *binary = NULL;
    retk_insn_t *insns = NULL;
    retk_disasm_text_t *texts = NULL;
    size_t insn_count = 0u;
    size_t index;
    int arg = 0;
    retk_status_t status;

    while (arg < argc) {
        if (strcmp(argv[arg], "--count") == 0) {
            if (arg + 1 >= argc || !retk_parse_count(argv[arg + 1], &count)) {
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "--count expects 1..1048576");
                return retk_cli_fail("disasm");
            }
            arg += 2;
            continue;
        }
        if (strcmp(argv[arg], "--va") == 0) {
            if (arg + 1 >= argc || !retk_parse_va(argv[arg + 1], &address)) {
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "--va expects a non-negative address");
                return retk_cli_fail("disasm");
            }
            has_address = 1;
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
    if (!has_address) {
        status = retk_binary_default_code_address(binary, &address);
        if (status != RETK_OK) {
            retk_binary_close(binary);
            return retk_cli_fail("disasm");
        }
    }

    requested = count;
    status = retk_disasm_range(cli->ctx, binary, address, requested, &insns,
                               &insn_count);
    if (status != RETK_OK) {
        retk_binary_close(binary);
        return retk_cli_fail("disasm");
    }
    status = retk_disasm_format(cli->ctx, binary, insns, insn_count, &texts);
    if (status != RETK_OK) {
        retk_disasm_free(insns, insn_count);
        retk_binary_close(binary);
        return retk_cli_fail("disasm");
    }

    for (index = 0u; index < insn_count; index++) {
        const retk_insn_t *insn = &insns[index];
        char bytes[3u * 16u + 1u];
        size_t byte_index;
        size_t offset = 0u;

        for (byte_index = 0u;
             byte_index < insn->size && byte_index < sizeof(insn->raw);
             byte_index++) {
            offset += (size_t)snprintf(bytes + offset, sizeof(bytes) - offset,
                                       "%02x", insn->raw[byte_index]);
        }
        (void)printf("0x%016llx  %-47s  %-10s %s\n",
                     (unsigned long long)insn->address, bytes,
                     texts[index].mnemonic, texts[index].operand_text);
    }

    retk_disasm_format_free(texts);
    retk_disasm_free(insns, insn_count);
    retk_binary_close(binary);
    return RETK_EXIT_OK;
}
