#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/cli.h"
#include "core/internal.h"

#define RETK_ASSEMBLE_INPUT_LIMIT ((size_t)1048576u)

static int retk_assemble_parse_address(const char *text, uint64_t *out)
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

static int retk_assemble_arch(const char *text, retk_arch_t *out)
{
    if (strcmp(text, "x86") == 0) {
        *out = RETK_ARCH_X86;
    } else if (strcmp(text, "x86_64") == 0) {
        *out = RETK_ARCH_X86_64;
    } else if (strcmp(text, "arm64") == 0 || strcmp(text, "aarch64") == 0) {
        *out = RETK_ARCH_ARM64;
    } else if (strcmp(text, "arm") == 0) {
        *out = RETK_ARCH_ARM;
    } else if (strcmp(text, "thumb") == 0) {
        *out = RETK_ARCH_THUMB;
    } else {
        return 0;
    }
    return 1;
}

static const char *retk_assemble_arch_name(retk_arch_t arch)
{
    switch (arch) {
    case RETK_ARCH_X86:
        return "x86";
    case RETK_ARCH_X86_64:
        return "x86_64";
    case RETK_ARCH_ARM64:
        return "arm64";
    case RETK_ARCH_ARM:
        return "arm";
    case RETK_ARCH_THUMB:
        return "thumb";
    default:
        return "unknown";
    }
}

int retk_cmd_assemble(retk_cli_t *cli, int argc, char **argv)
{
    retk_arch_t arch;
    uint64_t address;
    char *assembly;
    uint8_t *bytes = NULL;
    size_t assembly_size = 0u;
    size_t byte_count = 0u;
    size_t statement_count = 0u;
    size_t index;
    size_t output_offset = 0u;
    int32_t engine_error = 0;
    retk_status_t status;

    (void)cli;
    if (argc < 3 || !retk_assemble_arch(argv[0], &arch) ||
        !retk_assemble_parse_address(argv[1], &address)) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "usage: retk assemble <arch> <va> <assembly>");
        return retk_cli_fail("assemble");
    }
    for (index = 2u; index < (size_t)argc; index++) {
        size_t argument_size = strlen(argv[index]);

        if (argument_size > RETK_ASSEMBLE_INPUT_LIMIT - assembly_size - 1u) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "assembly text exceeds 1 MiB");
            return retk_cli_fail("assemble");
        }
        assembly_size += argument_size + (index + 1u < (size_t)argc ? 1u : 0u);
    }
    assembly = (char *)malloc(assembly_size + 1u);
    if (assembly == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "assembly input allocation failed");
        return retk_cli_fail("assemble");
    }
    for (index = 2u; index < (size_t)argc; index++) {
        size_t argument_size = strlen(argv[index]);

        if (index > 2u) {
            assembly[output_offset++] = ' ';
        }
        memcpy(assembly + output_offset, argv[index], argument_size);
        output_offset += argument_size;
    }
    assembly[output_offset] = '\0';
    if (!retk_assembler_available()) {
        free(assembly);
        retk_error_set(RETK_E_UNSUPPORTED,
                       "assembler backend is disabled; configure with RETK_WITH_KEYSTONE=ON");
        return retk_cli_fail("assemble");
    }
    status = retk_assemble(arch, address, assembly, &bytes, &byte_count,
                           &statement_count, &engine_error);
    free(assembly);
    if (status != RETK_OK) {
        retk_assemble_free(bytes);
        retk_error_set(status, "Keystone error %d", (int)engine_error);
        return retk_cli_fail("assemble");
    }
    (void)printf("arch=%s address=0x%llx statements=%zu bytes=",
                 retk_assemble_arch_name(arch),
                 (unsigned long long)address, statement_count);
    for (index = 0u; index < byte_count; index++) {
        (void)printf("%02x", bytes[index]);
    }
    (void)printf("\n");
    retk_assemble_free(bytes);
    return RETK_EXIT_OK;
}
