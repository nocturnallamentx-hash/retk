/* SPDX-License-Identifier: Apache-2.0 */
/*
 * retk_binary_open_memory: the same parse as a file open over borrowed
 * bytes, the failure contract on hostile input, and the guarantee that
 * closing the handle leaves the caller's buffer alone.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "retk/binary.h"
#include "retk/retk.h"
#include "test.h"

#define RETK_FIXTURE_PATH "tests/fixtures/elf/mini.elf"

static uint8_t *retk_read_fixture(size_t *out_size)
{
    FILE *file;
    long length;
    uint8_t *buffer;
    size_t got;

    *out_size = 0;
    file = fopen(RETK_FIXTURE_PATH, "rb");
    if (file == NULL || fseek(file, 0, SEEK_END) != 0) {
        if (file != NULL) {
            (void)fclose(file);
        }
        return NULL;
    }
    length = ftell(file);
    if (length <= 0 || fseek(file, 0, SEEK_SET) != 0) {
        (void)fclose(file);
        return NULL;
    }
    buffer = (uint8_t *)malloc((size_t)length);
    if (buffer == NULL) {
        (void)fclose(file);
        return NULL;
    }
    got = fread(buffer, 1u, (size_t)length, file);
    (void)fclose(file);
    if (got != (size_t)length) {
        free(buffer);
        return NULL;
    }
    *out_size = (size_t)length;
    return buffer;
}

int main(void)
{
    retk_config_t config;
    retk_context_t *ctx = NULL;
    retk_binary_t *from_memory = NULL;
    retk_binary_t *from_file = NULL;
    retk_binary_t *probe = NULL;
    uint8_t *bytes;
    uint8_t garbage[64];
    size_t size;
    size_t prefix;
    retk_format_t format = RETK_FORMAT_UNKNOWN;
    uint64_t entry_memory = 0;
    uint64_t entry_file = 0;
    char hex_memory[RETK_SHA256_HEX_SIZE];
    char hex_file[RETK_SHA256_HEX_SIZE];

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.worker_count = 1;
    RETK_REQUIRE(retk_initialize(&config, &ctx) == RETK_OK);

    bytes = retk_read_fixture(&size);
    RETK_REQUIRE(bytes != NULL);
    RETK_REQUIRE(size > 64u);

    /* A borrowed buffer must produce the same image as the file mapping. */
    RETK_REQUIRE(retk_binary_open_memory(ctx, bytes, size, &from_memory) ==
                 RETK_OK);
    RETK_CHECK(retk_binary_path(from_memory) == NULL);
    RETK_CHECK(retk_binary_format(from_memory, &format) == RETK_OK);
    RETK_CHECK(format == RETK_FORMAT_ELF);
    RETK_CHECK(retk_binary_entry(from_memory, &entry_memory) == RETK_OK);

    RETK_REQUIRE(retk_binary_open(ctx, RETK_FIXTURE_PATH, &from_file) ==
                 RETK_OK);
    RETK_CHECK(retk_binary_entry(from_file, &entry_file) == RETK_OK);
    RETK_CHECK(entry_memory == entry_file);
    RETK_CHECK(retk_binary_section_count(from_memory) ==
               retk_binary_section_count(from_file));
    RETK_CHECK(retk_binary_symbol_count(from_memory) ==
               retk_binary_symbol_count(from_file));
    RETK_CHECK(retk_binary_string_count(from_memory) ==
               retk_binary_string_count(from_file));
    RETK_REQUIRE(retk_binary_sha256(from_memory, hex_memory,
                                    sizeof(hex_memory)) == RETK_OK);
    RETK_REQUIRE(retk_binary_sha256(from_file, hex_file, sizeof(hex_file)) ==
                 RETK_OK);
    RETK_CHECK(strcmp(hex_memory, hex_file) == 0);

    retk_binary_close(from_memory);
    retk_binary_close(from_file);
    from_memory = NULL;
    from_file = NULL;

    /* close() must not have touched the caller's bytes: the header is still
     * there, and the buffer is still ours to free. */
    RETK_CHECK(memcmp(bytes, "\x7f" "ELF", 4) == 0);

    /* Argument contract. */
    RETK_CHECK(retk_binary_open_memory(ctx, NULL, size, &probe) ==
               RETK_E_INVALID_ARGUMENT);
    RETK_CHECK(retk_binary_open_memory(ctx, bytes, 0u, &probe) ==
               RETK_E_INVALID_ARGUMENT);
    RETK_CHECK(retk_binary_open_memory(NULL, bytes, size, &probe) ==
               RETK_E_INVALID_ARGUMENT);
    RETK_CHECK(probe == NULL);

    /* Wrong format reports RETK_E_FORMAT and leaves *out NULL. */
    memset(garbage, 0xA5, sizeof(garbage));
    RETK_CHECK(retk_binary_open_memory(ctx, garbage, sizeof(garbage), &probe) ==
               RETK_E_FORMAT);
    RETK_CHECK(probe == NULL);
    RETK_CHECK(retk_binary_open_memory(ctx, bytes, 4u, &probe) ==
               RETK_E_FORMAT);
    RETK_CHECK(probe == NULL);

    /* Every truncated prefix of a real image must fail cleanly (or, where
     * the loader accepts a shorter header, close without faulting). */
    for (prefix = 1u; prefix < 96u && prefix < size; ++prefix) {
        retk_status_t status =
            retk_binary_open_memory(ctx, bytes, prefix, &probe);

        if (status == RETK_OK) {
            retk_binary_close(probe);
        } else {
            RETK_CHECK(probe == NULL);
        }
        probe = NULL;
    }

    free(bytes);
    retk_shutdown(ctx);
    RETK_TEST_END();
}
