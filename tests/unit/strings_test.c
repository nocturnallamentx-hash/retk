/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "retk/retk.h"
#include "test.h"

#ifdef _WIN32
#include <process.h>
#define RETK_TEST_PID ((long)_getpid())
#else
#include <unistd.h>
#define RETK_TEST_PID ((long)getpid())
#endif

#define RETK_STR_ELF_SIZE 0x800u
#define RETK_STR_ELF_CODE_OFFSET 0x100u
#define RETK_STR_ELF_CODE_SIZE 0x500u
#define RETK_STR_PE_SIZE 0x400u
#define RETK_STR_PE_TEXT_OFFSET 0x200u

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

static void retk_build_elf_strings(uint8_t *buffer, size_t size)
{
    uint8_t *code = buffer + RETK_STR_ELF_CODE_OFFSET;
    size_t index;

    memset(buffer, 0, size);
    memcpy(buffer, "\x7f" "ELF", 4);
    buffer[4] = 2; /* ELFCLASS64 */
    buffer[5] = 1; /* ELFDATA2LSB */
    buffer[6] = 1; /* EV_CURRENT */

    retk_put16(buffer + 16, 2);  /* ET_EXEC */
    retk_put16(buffer + 18, 62); /* EM_X86_64 */
    retk_put32(buffer + 20, 1);
    retk_put64(buffer + 24, 0x400000u); /* e_entry */
    retk_put64(buffer + 32, 64);        /* e_phoff */
    retk_put64(buffer + 40, 0);         /* no section table */
    retk_put16(buffer + 52, 64);        /* e_ehsize */
    retk_put16(buffer + 54, 56);        /* e_phentsize */
    retk_put16(buffer + 56, 1);         /* e_phnum */
    retk_put16(buffer + 58, 64);
    retk_put16(buffer + 60, 0);
    retk_put16(buffer + 62, 0);

    retk_put32(buffer + 64, 1); /* PT_LOAD */
    retk_put32(buffer + 68, 5);
    retk_put64(buffer + 72, RETK_STR_ELF_CODE_OFFSET);
    retk_put64(buffer + 80, 0x400000u);
    retk_put64(buffer + 88, 0x400000u);
    retk_put64(buffer + 96, RETK_STR_ELF_CODE_SIZE);
    retk_put64(buffer + 104, RETK_STR_ELF_CODE_SIZE);
    retk_put64(buffer + 112, 0x1000u);

    for (index = 0; index < RETK_STR_ELF_CODE_SIZE; index++) {
        code[index] = 0x90; /* NOP: not printable, splits runs */
    }
    memcpy(code + 0x08, "hello world", 11); /* VA 0x400008 */
    code[0x13] = '\0';
    code[0x14] = 'a';
    code[0x15] = 'b'; /* two bytes: below the minimum length */
    code[0x16] = '\0';
    memcpy(code + 0x17, "retk", 4); /* VA 0x400017 */
    code[0x1b] = '\0';

    /* 1025 printable bytes: reported truncated to the 1024-byte cap. */
    memset(code + 0x20, 'A', 1024);
    code[0x20 + 1024] = 'B';
    code[0x20 + 1025] = '\0';
}

static void retk_put_section(uint8_t *p, const char *name, uint32_t virtual_size,
                             uint32_t virtual_address, uint32_t raw_size,
                             uint32_t raw_offset, uint32_t characteristics)
{
    size_t index = 0;

    while (index < 8u && name[index] != '\0') {
        p[index] = (uint8_t)name[index];
        index++;
    }
    for (; index < 8u; index++) {
        p[index] = 0;
    }
    retk_put32(p + 8, virtual_size);
    retk_put32(p + 12, virtual_address);
    retk_put32(p + 16, raw_size);
    retk_put32(p + 20, raw_offset);
    retk_put32(p + 36, characteristics);
}

static void retk_build_pe_strings(uint8_t *buffer, size_t size)
{
    const uint32_t coff = 0x44u;
    const uint32_t optional = 0x58u;
    const uint32_t section_table = optional + 0xf0u;

    memset(buffer, 0, size);
    buffer[0] = 'M';
    buffer[1] = 'Z';
    retk_put32(buffer + 0x3c, 0x40u);
    memcpy(buffer + 0x40, "PE\0\0", 4);

    retk_put16(buffer + coff, 0x8664u); /* AMD64 */
    retk_put16(buffer + coff + 2, 1);
    retk_put16(buffer + coff + 16, 0xf0u);

    retk_put16(buffer + optional, 0x020bu); /* PE32+ */
    retk_put32(buffer + optional + 16, 0x1000u);
    retk_put64(buffer + optional + 24, 0x140000000u);
    retk_put32(buffer + optional + 32, 0x1000u);
    retk_put32(buffer + optional + 36, 0x200u);
    retk_put32(buffer + optional + 56, 0x2000u);
    retk_put32(buffer + optional + 60, 0x200u);
    retk_put32(buffer + optional + 108, 0);

    retk_put_section(buffer + section_table, ".rdata", 0x200u, 0x1000u, 0x200u,
                     RETK_STR_PE_TEXT_OFFSET, 0x40000040u);

    buffer[RETK_STR_PE_TEXT_OFFSET] = 0xc3; /* ret */
    buffer[RETK_STR_PE_TEXT_OFFSET + 1] = 0x90;
    buffer[RETK_STR_PE_TEXT_OFFSET + 2] = 0x90;
    buffer[RETK_STR_PE_TEXT_OFFSET + 3] = 0x90;
    memcpy(buffer + RETK_STR_PE_TEXT_OFFSET + 4, "pe string",
           sizeof("pe string"));
}

static int retk_write_file(const char *path, const uint8_t *data, size_t size)
{
    FILE *file = fopen(path, "wb");
    int ok;

    if (file == NULL) {
        return 0;
    }
    ok = fwrite(data, 1u, size, file) == size;
    (void)fclose(file);
    return ok;
}

static int retk_check_elf(const char *path, retk_context_t *ctx)
{
    retk_binary_t *binary = NULL;
    retk_string_t item;
    size_t index;

    RETK_REQUIRE(retk_binary_open(ctx, path, &binary) == RETK_OK);
    RETK_CHECK(retk_binary_string_count(binary) == 3u);

    RETK_REQUIRE(retk_binary_string_at(binary, 0, &item) == RETK_OK);
    RETK_CHECK(item.length == 11u);
    RETK_CHECK(memcmp(item.bytes, "hello world", 11) == 0);
    RETK_CHECK(item.va == 0x400008u);

    RETK_REQUIRE(retk_binary_string_at(binary, 1, &item) == RETK_OK);
    RETK_CHECK(item.length == 4u);
    RETK_CHECK(memcmp(item.bytes, "retk", 4) == 0);
    RETK_CHECK(item.va == 0x400017u);

    RETK_REQUIRE(retk_binary_string_at(binary, 2, &item) == RETK_OK);
    RETK_CHECK(item.length == 1024u);
    RETK_CHECK(item.va == 0x400020u);
    for (index = 0; index < 1024u; index++) {
        RETK_CHECK(item.bytes[index] == 'A');
    }

    RETK_CHECK(retk_binary_string_at(binary, 3, &item) == RETK_E_NOT_FOUND);
    RETK_CHECK(retk_binary_string_at(binary, 0, NULL) ==
               RETK_E_INVALID_ARGUMENT);
    RETK_CHECK(retk_binary_string_count(NULL) == 0u);

    retk_binary_close(binary);
    return 1;
}

static int retk_check_pe(const char *path, retk_context_t *ctx)
{
    retk_binary_t *binary = NULL;
    retk_string_t item;

    RETK_REQUIRE(retk_binary_open(ctx, path, &binary) == RETK_OK);
    RETK_CHECK(retk_binary_string_count(binary) == 1u);

    RETK_REQUIRE(retk_binary_string_at(binary, 0, &item) == RETK_OK);
    RETK_CHECK(item.length == 9u);
    RETK_CHECK(memcmp(item.bytes, "pe string", 9) == 0);
    RETK_CHECK(item.va == 0x140001004u);

    retk_binary_close(binary);
    return 1;
}

int main(void)
{
    retk_config_t config;
    retk_context_t *ctx = NULL;
    uint8_t image[RETK_STR_ELF_SIZE];
    char elf_path[96];
    char pe_path[96];

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.worker_count = 1;

    RETK_REQUIRE(retk_initialize(&config, &ctx) == RETK_OK);

    (void)snprintf(elf_path, sizeof(elf_path), "retk_str_%ld.elf",
                   RETK_TEST_PID);
    (void)snprintf(pe_path, sizeof(pe_path), "retk_str_%ld.exe",
                   RETK_TEST_PID);

    retk_build_elf_strings(image, sizeof(image));
    RETK_REQUIRE(retk_write_file(elf_path, image, sizeof(image)));
    RETK_REQUIRE(retk_check_elf(elf_path, ctx));

    retk_build_pe_strings(image, RETK_STR_PE_SIZE);
    RETK_REQUIRE(retk_write_file(pe_path, image, RETK_STR_PE_SIZE));
    RETK_REQUIRE(retk_check_pe(pe_path, ctx));

    (void)remove(elf_path);
    (void)remove(pe_path);
    retk_shutdown(ctx);
    RETK_TEST_END();
}
