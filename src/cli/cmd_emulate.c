#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/cli.h"
#include "core/internal.h"

#define RETK_EMULATE_MAX_CODE ((size_t)16777216u)
#define RETK_EMULATE_MAX_COUNT ((size_t)10000000u)

static int retk_emulate_parse_number(const char *text, uint64_t *out)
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

static int retk_emulate_parse_hex(const char *text, uint8_t **out,
                                  size_t *out_size)
{
    size_t length;
    size_t index;
    uint8_t *bytes;

    if (text == NULL || out == NULL || out_size == NULL) {
        return 0;
    }
    length = strlen(text);
    if (length == 0u || (length & 1u) != 0u ||
        length / 2u > RETK_EMULATE_MAX_CODE) {
        return 0;
    }
    bytes = (uint8_t *)malloc(length / 2u);
    if (bytes == NULL) {
        return 0;
    }
    for (index = 0u; index < length; index += 2u) {
        char pair[3];
        char *end = NULL;
        unsigned long value;

        pair[0] = text[index];
        pair[1] = text[index + 1u];
        pair[2] = '\0';
        errno = 0;
        value = strtoul(pair, &end, 16);
        if (errno == ERANGE || end == pair || *end != '\0' || value > 255u) {
            free(bytes);
            return 0;
        }
        bytes[index / 2u] = (uint8_t)value;
    }
    *out = bytes;
    *out_size = length / 2u;
    return 1;
}

static int retk_emulate_parse_arch(const char *text, retk_arch_t *out)
{
    if (text == NULL || out == NULL) {
        return 0;
    }
    if (strcmp(text, "x86") == 0) {
        *out = RETK_ARCH_X86;
    } else if (strcmp(text, "x86_64") == 0) {
        *out = RETK_ARCH_X86_64;
    } else if (strcmp(text, "arm64") == 0 || strcmp(text, "aarch64") == 0) {
        *out = RETK_ARCH_ARM64;
    } else {
        return 0;
    }
    return 1;
}

int retk_cmd_emulate(retk_cli_t *cli, int argc, char **argv)
{
    retk_arch_t arch;
    retk_emulator_t *emulator = NULL;
    retk_emulator_result_t result;
    retk_status_t status;
    uint8_t *code = NULL;
    size_t code_size = 0u;
    size_t count = 100000u;
    uint64_t address;
    uint32_t timeout_ms = 1000u;
    int index = 3;
    const char *register_names[4];
    size_t register_count;
    size_t register_index;

    (void)cli;
    if (argc < 3 || !retk_emulate_parse_arch(argv[0], &arch) ||
        !retk_emulate_parse_number(argv[1], &address) ||
        !retk_emulate_parse_hex(argv[2], &code, &code_size)) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "usage: retk emulate <arch> <va> <hexbytes> [--count N] [--timeout-ms N]");
        return retk_cli_fail("emulate");
    }
    while (index < argc) {
        uint64_t value;

        if (strcmp(argv[index], "--count") == 0 && index + 1 < argc) {
            if (!retk_emulate_parse_number(argv[index + 1], &value) ||
                value == 0u || value > RETK_EMULATE_MAX_COUNT) {
                free(code);
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "--count expects 1..10000000");
                return retk_cli_fail("emulate");
            }
            count = (size_t)value;
            index += 2;
        } else if (strcmp(argv[index], "--timeout-ms") == 0 &&
                   index + 1 < argc) {
            if (!retk_emulate_parse_number(argv[index + 1], &value) ||
                value > 60000u) {
                free(code);
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "--timeout-ms expects 0..60000");
                return retk_cli_fail("emulate");
            }
            timeout_ms = (uint32_t)value;
            index += 2;
        } else {
            free(code);
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "unknown or incomplete emulate option");
            return retk_cli_fail("emulate");
        }
    }
    if (!retk_emulator_available()) {
        free(code);
        retk_error_set(RETK_E_UNSUPPORTED,
                       "emulation backend is disabled; configure with RETK_WITH_UNICORN=ON");
        return retk_cli_fail("emulate");
    }
    status = retk_emulator_create(arch, &emulator);
    if (status == RETK_OK) {
        status = retk_emulator_map(emulator, address, code_size,
                                   RETK_EMU_MEM_READ | RETK_EMU_MEM_WRITE |
                                       RETK_EMU_MEM_EXEC);
    }
    if (status == RETK_OK) {
        status = retk_emulator_write(emulator, address, code, code_size);
    }
    if (status != RETK_OK) {
        free(code);
        retk_emulator_destroy(emulator);
        retk_error_set(status, "could not prepare emulation memory");
        return retk_cli_fail("emulate");
    }
    status = retk_emulator_run(emulator, address,
                               address + (uint64_t)code_size, timeout_ms,
                               count, &result);
    free(code);
    if (status != RETK_OK && status != RETK_E_TIMEOUT) {
        retk_emulator_destroy(emulator);
        retk_error_set(status, "Unicorn engine error %d",
                       (int)result.engine_error);
        return retk_cli_fail("emulate");
    }
    if (arch == RETK_ARCH_X86) {
        register_names[0] = "eax";
        register_names[1] = "ebx";
        register_names[2] = "ecx";
        register_names[3] = "edx";
    } else if (arch == RETK_ARCH_X86_64) {
        register_names[0] = "rax";
        register_names[1] = "rbx";
        register_names[2] = "rcx";
        register_names[3] = "rdx";
    } else {
        register_names[0] = "x0";
        register_names[1] = "x1";
        register_names[2] = "x2";
        register_names[3] = "x3";
    }
    register_count = sizeof(register_names) / sizeof(register_names[0]);
    (void)printf("arch=%s start=0x%llx pc=0x%llx instructions=%zu",
                 arch == RETK_ARCH_X86 ? "x86" :
                 arch == RETK_ARCH_X86_64 ? "x86_64" : "arm64",
                 (unsigned long long)address,
                 (unsigned long long)result.program_counter,
                 result.instructions_executed);
    for (register_index = 0u; register_index < register_count;
         register_index++) {
        uint64_t value = 0u;

        if (retk_emulator_register_get(emulator, register_names[register_index],
                                       &value) == RETK_OK) {
            (void)printf(" %s=0x%llx", register_names[register_index],
                         (unsigned long long)value);
        }
    }
    if (result.timed_out) {
        (void)printf(" timed_out=true");
    }
    (void)printf(" engine_error=%d\n", (int)result.engine_error);
    retk_emulator_destroy(emulator);
    return status == RETK_E_TIMEOUT ? RETK_EXIT_FAILURE : RETK_EXIT_OK;
}
