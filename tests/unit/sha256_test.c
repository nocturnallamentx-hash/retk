/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "loader/internal.h"
#include "retk/retk.h"
#include "test.h"

#ifdef _WIN32
#include <process.h>
#define RETK_TEST_PID ((long)_getpid())
#else
#include <unistd.h>
#define RETK_TEST_PID ((long)getpid())
#endif

#define RETK_SHA_PE_SIZE 0x400u

static void retk_put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value & 0xffu);
    p[1] = (uint8_t)((value >> 8) & 0xffu);
}

static void retk_put32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value & 0xffu);
    p[1] = (uint8_t)((value >> 8) & 0xffu);
    p[2] = (uint8_t)((value >> 16) & 0xffu);
    p[3] = (uint8_t)((value >> 24) & 0xffu);
}

static void retk_put64(uint8_t *p, uint64_t value)
{
    int index;

    for (index = 0; index < 8; index++) {
        p[index] = (uint8_t)((value >> (8 * index)) & 0xffu);
    }
}

static void retk_check_hex(const uint8_t *data, size_t length,
                           const char *expected, const char *label)
{
    uint8_t digest[32];
    char hex[RETK_SHA256_HEX_SIZE];
    size_t index;
    size_t expected_length = strlen(expected);

    retk_sha256_buffer(data, length, digest);
    for (index = 0; index < 32u; index++) {
        static const char digits[] = "0123456789abcdef";

        hex[index * 2u] = digits[digest[index] >> 4];
        hex[index * 2u + 1u] = digits[digest[index] & 0x0fu];
    }
    hex[64] = '\0';

    if (strcmp(hex, expected) != 0) {
        (void)fprintf(stderr, "FAIL %s: got %s want %s\n", label, hex,
                      expected);
        retk_test_failures++;
    }
    RETK_CHECK(expected_length == 64u);
}

static void retk_build_pe(uint8_t *buffer, size_t size)
{
    const uint32_t coff = 0x44u;
    const uint32_t optional = 0x58u;
    const uint32_t section_table = optional + 0xf0u;
    size_t index;

    memset(buffer, 0, size);
    buffer[0] = 'M';
    buffer[1] = 'Z';
    retk_put32(buffer + 0x3c, 0x40u);
    memcpy(buffer + 0x40, "PE\0\0", 4);

    retk_put16(buffer + coff, 0x8664u);
    retk_put16(buffer + coff + 2, 1);
    retk_put16(buffer + coff + 16, 0xf0u);

    retk_put16(buffer + optional, 0x020bu);
    retk_put32(buffer + optional + 16, 0x1000u);
    retk_put64(buffer + optional + 24, 0x140000000u);
    retk_put32(buffer + optional + 32, 0x1000u);
    retk_put32(buffer + optional + 36, 0x200u);
    retk_put32(buffer + optional + 56, 0x2000u);
    retk_put32(buffer + optional + 60, 0x200u);
    retk_put32(buffer + optional + 108, 0);

    memcpy(buffer + section_table, ".text", 6);
    retk_put32(buffer + section_table + 8, 0x100u);
    retk_put32(buffer + section_table + 12, 0x1000u);
    retk_put32(buffer + section_table + 16, 0x200u);
    retk_put32(buffer + section_table + 20, 0x200u);
    retk_put32(buffer + section_table + 36, 0x60000020u);
    buffer[0x200] = 0xc3;
    for (index = 1; index < 0x100u; index++) {
        buffer[0x200 + index] = (uint8_t)index;
    }
}

int main(void)
{
    static const char *const vector_one =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    static const char *const vector_two =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    static const char *const vector_three =
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
    static const char *const vector_million =
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    static const char sample[] =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    retk_config_t config;
    retk_context_t *ctx = NULL;
    retk_binary_t *binary = NULL;
    uint8_t image[RETK_SHA_PE_SIZE];
    uint8_t expected[32];
    char hex[RETK_SHA256_HEX_SIZE];
    char short_hex[16];
    char path[96];
    uint8_t *million;
    size_t index;

    retk_check_hex((const uint8_t *)"", 0, vector_one, "empty");
    retk_check_hex((const uint8_t *)"abc", 3, vector_two, "abc");
    retk_check_hex((const uint8_t *)sample, strlen(sample), vector_three,
                   "sample");

    million = (uint8_t *)malloc(1000000u);
    RETK_REQUIRE(million != NULL);
    memset(million, 'a', 1000000u);
    retk_check_hex(million, 1000000u, vector_million, "million a");
    free(million);

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.worker_count = 1;
    RETK_REQUIRE(retk_initialize(&config, &ctx) == RETK_OK);

    (void)snprintf(path, sizeof(path), "retk_sha_%ld.exe", RETK_TEST_PID);
    {
        FILE *file;

        retk_build_pe(image, sizeof(image));
        file = fopen(path, "wb");
        RETK_REQUIRE(file != NULL);
        RETK_REQUIRE(fwrite(image, 1u, sizeof(image), file) == sizeof(image));
        (void)fclose(file);
    }

    RETK_REQUIRE(retk_binary_open(ctx, path, &binary) == RETK_OK);
    retk_sha256_buffer(image, sizeof(image), expected);
    RETK_REQUIRE(retk_binary_sha256(binary, hex, sizeof(hex)) == RETK_OK);
    RETK_CHECK(strlen(hex) == 64u);
    for (index = 0; index < 64u; index++) {
        char c = hex[index];

        RETK_CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    }
    {
        char recomputed[RETK_SHA256_HEX_SIZE];
        static const char digits[] = "0123456789abcdef";

        for (index = 0; index < 32u; index++) {
            recomputed[index * 2u] = digits[expected[index] >> 4];
            recomputed[index * 2u + 1u] = digits[expected[index] & 0x0fu];
        }
        recomputed[64] = '\0';
        RETK_CHECK(strcmp(hex, recomputed) == 0);
    }

    RETK_CHECK(retk_binary_sha256(binary, short_hex, sizeof(short_hex)) ==
               RETK_E_INVALID_ARGUMENT);
    RETK_CHECK(retk_binary_sha256(binary, NULL, sizeof(hex)) ==
               RETK_E_INVALID_ARGUMENT);
    RETK_CHECK(retk_binary_sha256(NULL, hex, sizeof(hex)) ==
               RETK_E_INVALID_ARGUMENT);

    retk_binary_close(binary);
    (void)remove(path);
    retk_shutdown(ctx);
    RETK_TEST_END();
}
