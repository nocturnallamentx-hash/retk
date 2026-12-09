#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "analysis/internal/analysis_internal.h"
#include "arch/internal/arch_internal.h"
#include "cli/cli.h"
#include "core/internal.h"

#define RETK_XREF_DEFAULT_COUNT 4096u
#define RETK_XREF_MAX_COUNT RETK_DISASM_MAX_INSNS
#define RETK_XREF_JSON_CAP (4u * 1024u * 1024u)

static int parse_count(const char *text, size_t *out)
{
    char *end = NULL;
    unsigned long value;

    if (text == NULL || out == NULL || text[0] == '\0') {
        return 0;
    }
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno == ERANGE || end == text || *end != '\0' || value == 0u ||
        value > RETK_XREF_MAX_COUNT) {
        return 0;
    }
    *out = (size_t)value;
    return 1;
}

static int parse_va(const char *text, uint64_t *out)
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

static const char *xref_name(retk_xref_kind_t kind)
{
    switch (kind) {
    case RETK_XREF_CALL:  return "call";
    case RETK_XREF_JUMP:  return "jump";
    case RETK_XREF_READ:  return "read";
    case RETK_XREF_WRITE: return "write";
    default:              return "other";
    }
}

int retk_cmd_xrefs(retk_cli_t *cli, int argc, char **argv)
{
    const char *path = NULL;
    size_t count = RETK_XREF_DEFAULT_COUNT;
    uint64_t address = 0u;
    int json = 0;
    int arg = 0;
    retk_binary_t *binary = NULL;
    retk_insn_t *insns = NULL;
    size_t insn_count = 0u;
    retk_analysis_t *analysis = NULL;
    const retk_arch_descriptor_t *arch = NULL;
    retk_status_t status;
    size_t index;

    while (arg < argc) {
        if (strcmp(argv[arg], "--va") == 0) {
            if (arg + 1 >= argc || !parse_va(argv[arg + 1], &address)) {
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "--va expects a non-negative address");
                return retk_cli_fail("xrefs");
            }
            arg += 2;
            continue;
        }
        if (strcmp(argv[arg], "--count") == 0) {
            if (arg + 1 >= argc || !parse_count(argv[arg + 1], &count)) {
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "--count expects 1..1048576");
                return retk_cli_fail("xrefs");
            }
            arg += 2;
            continue;
        }
        if (strcmp(argv[arg], "--json") == 0) {
            json = 1;
            arg++;
            continue;
        }
        if (path != NULL) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "xrefs accepts exactly one binary path");
            return retk_cli_fail("xrefs");
        }
        path = argv[arg++];
    }
    if (path == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "missing binary path");
        return retk_cli_fail("xrefs");
    }

    status = retk_binary_open(cli->ctx, path, &binary);
    if (status != RETK_OK) {
        return retk_cli_fail("xrefs");
    }
    {
        retk_arch_t public_arch = RETK_ARCH_UNKNOWN;
        retk_arch_id_t arch_id;

        if (retk_binary_arch(binary, &public_arch) == RETK_OK &&
            retk_arch_id_from_public(public_arch, &arch_id) == RETK_OK) {
            arch = retk_arch_get(arch_id);
        }
    }
    if (address == 0u) {
        status = retk_binary_default_code_address(binary, &address);
        if (status != RETK_OK) {
            retk_binary_close(binary);
            return retk_cli_fail("xrefs");
        }
    }
    status = retk_disasm_range(cli->ctx, binary, address, count, &insns,
                               &insn_count);
    if (status == RETK_OK) {
        status = retk_analysis_create(insns, insn_count, address, &analysis);
    }
    if (status == RETK_OK) {
        status = retk_analysis_build_xrefs(analysis);
    }
    if (status != RETK_OK) {
        retk_analysis_destroy(analysis);
        retk_disasm_free(insns, insn_count);
        retk_binary_close(binary);
        return retk_cli_fail("xrefs");
    }

    if (json) {
        char *buffer = (char *)malloc(RETK_XREF_JSON_CAP);
        size_t used = 0u;

        if (buffer == NULL) {
            retk_analysis_destroy(analysis);
            retk_disasm_free(insns, insn_count);
            retk_binary_close(binary);
            retk_error_set(RETK_E_OUT_OF_MEMORY, "xrefs JSON buffer allocation failed");
            return retk_cli_fail("xrefs");
        }
        status = retk_analysis_export_json(analysis, buffer, RETK_XREF_JSON_CAP,
                                           &used);
        if (status == RETK_OK && fwrite(buffer, 1u, used, stdout) != used) {
            status = RETK_E_IO;
            retk_error_set(RETK_E_IO, "xrefs could not write JSON output");
        }
        free(buffer);
    } else {
        (void)printf("range=0x%llx count=%zu xrefs=%zu\n",
                     (unsigned long long)address, insn_count,
                     analysis->xref_count);
        for (index = 0u; index < analysis->xref_count; ++index) {
            const retk_xref_t *xref = &analysis->xrefs[index];
            const retk_register_t *reg = NULL;
            char target[32];

            if (arch != NULL && xref->reg_id != 0u) {
                reg = retk_arch_reg_by_id(arch, xref->reg_id);
            }
            if (xref->to != 0u) {
                (void)snprintf(target, sizeof target, "0x%016llx",
                               (unsigned long long)xref->to);
            } else {
                (void)snprintf(target, sizeof target, "mem");
            }
            (void)printf("0x%016llx -> %-18s %-5s %s\n",
                         (unsigned long long)xref->from, target,
                         xref_name(xref->kind),
                         reg != NULL ? reg->name : "");
        }
    }

    retk_analysis_destroy(analysis);
    retk_disasm_free(insns, insn_count);
    retk_binary_close(binary);
    if (status != RETK_OK) {
        return retk_cli_fail("xrefs");
    }
    return RETK_EXIT_OK;
}
