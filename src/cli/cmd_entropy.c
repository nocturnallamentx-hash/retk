#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

#include "cli/cli.h"
#include "core/internal.h"

#define RETK_ENTROPY_BLOCK 65536u

static double entropy_value(const uint64_t *counts, uint64_t total)
{
    double result = 0.0;
    size_t index;

    if (total == 0u) {
        return 0.0;
    }
    for (index = 0u; index < 256u; ++index) {
        if (counts[index] != 0u) {
            double probability = (double)counts[index] / (double)total;

            result -= probability * (probability > 0.0 ?
                                     (double)(log(probability) / log(2.0)) :
                                     0.0);
        }
    }
    return result;
}

static const char *entropy_class(double value)
{
    if (value >= 7.2) {
        return "high-entropy";
    }
    if (value <= 1.0) {
        return "low-entropy";
    }
    return "mixed";
}

int retk_cmd_entropy(retk_cli_t *cli, int argc, char **argv)
{
    const char *path = NULL;
    retk_binary_t *binary = NULL;
    retk_status_t status;
    int arg = 0;
    size_t index;

    while (arg < argc) {
        if (path != NULL) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "entropy accepts exactly one binary path");
            return retk_cli_fail("entropy");
        }
        path = argv[arg++];
    }
    if (path == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "missing binary path");
        return retk_cli_fail("entropy");
    }
    status = retk_binary_open(cli->ctx, path, &binary);
    if (status != RETK_OK) {
        return retk_cli_fail("entropy");
    }

    for (index = 0u; index < retk_binary_section_count(binary); ++index) {
        retk_section_t section;
        uint64_t counts[256] = { 0u };
        uint8_t buffer[RETK_ENTROPY_BLOCK];
        uint64_t offset = 0u;
        uint64_t total = 0u;

        status = retk_binary_section_at(binary, index, &section);
        if (status != RETK_OK) {
            break;
        }
        while (offset < section.size) {
            size_t want = section.size - offset > sizeof(buffer)
                              ? sizeof(buffer)
                              : (size_t)(section.size - offset);
            size_t got = 0u;
            size_t byte;

            status = retk_binary_read(binary, section.va + offset, buffer,
                                      want, &got);
            if (status != RETK_OK || got == 0u) {
                status = RETK_OK;
                break;
            }
            for (byte = 0u; byte < got; ++byte) {
                counts[buffer[byte]]++;
            }
            total += got;
            offset += got;
        }
        if (total != 0u) {
            double value = entropy_value(counts, total);

            (void)printf("%zu  %-24s va=0x%016llx size=0x%llx "
                         "bytes=%llu entropy=%.4f %s\n",
                         index, section.name != NULL ? section.name : "",
                         (unsigned long long)section.va,
                         (unsigned long long)section.size,
                         (unsigned long long)total, value,
                         entropy_class(value));
        }
    }
    retk_binary_close(binary);
    if (status != RETK_OK) {
        return retk_cli_fail("entropy");
    }
    return RETK_EXIT_OK;
}
