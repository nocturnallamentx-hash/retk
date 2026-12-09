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

#define RETK_PE_FIXTURE_SIZE 0x800u
#define RETK_PE32_FIXTURE_SIZE 0x400u
#define RETK_PE_TEXT_CODE_OFFSET 0x200u
#define RETK_PE_RDATA_OFFSET 0x400u
#define RETK_PE32_TEXT_OFFSET 0x200u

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

static void retk_build_pe64(uint8_t *buffer, size_t size)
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
    retk_put16(buffer + coff + 2, 2);   /* sections */
    retk_put32(buffer + coff + 8, 0x700u); /* COFF string table */
    retk_put32(buffer + coff + 12, 0);     /* no COFF symbols */
    retk_put16(buffer + coff + 16, 0xf0u); /* optional size */

    retk_put16(buffer + optional, 0x020bu); /* PE32+ */
    retk_put32(buffer + optional + 16, 0x1000u); /* entry RVA */
    retk_put64(buffer + optional + 24, 0x140000000u); /* image base */
    retk_put32(buffer + optional + 32, 0x1000u); /* section align */
    retk_put32(buffer + optional + 36, 0x200u);  /* file align */
    retk_put32(buffer + optional + 56, 0x3000u); /* image size */
    retk_put32(buffer + optional + 60, 0x400u);  /* headers size */
    retk_put32(buffer + optional + 108, 2);      /* data directories */
    retk_put32(buffer + optional + 112, 0x2000u); /* export RVA */
    retk_put32(buffer + optional + 116, 0x80u);   /* export size */
    retk_put32(buffer + optional + 120, 0x2100u); /* import RVA */
    retk_put32(buffer + optional + 124, 0x28u);   /* import size */

    retk_put_section(buffer + section_table, ".text", 0x100u, 0x1000u, 0x200u,
                     RETK_PE_TEXT_CODE_OFFSET, 0x60000020u);
    retk_put_section(buffer + section_table + 40u, "/4", 0x400u, 0x2000u,
                     0x400u, RETK_PE_RDATA_OFFSET, 0x40000040u);

    buffer[RETK_PE_TEXT_CODE_OFFSET] = 0xc3; /* ret */

    /* Export directory at RVA 0x2000 (file 0x400). */
    retk_put32(buffer + 0x400 + 12, 0x2060u); /* module name RVA */
    retk_put32(buffer + 0x400 + 20, 1);       /* functions */
    retk_put32(buffer + 0x400 + 24, 1);       /* names */
    retk_put32(buffer + 0x400 + 28, 0x2040u); /* address of functions */
    retk_put32(buffer + 0x400 + 32, 0x2048u); /* address of names */
    retk_put32(buffer + 0x400 + 36, 0x2050u); /* address of ordinals */
    retk_put32(buffer + 0x440, 0x1000u);      /* function RVA */
    retk_put32(buffer + 0x448, 0x2070u);      /* name RVA */
    retk_put16(buffer + 0x450, 0);            /* ordinal index */
    memcpy(buffer + 0x460, "retk_test.dll", sizeof("retk_test.dll"));
    memcpy(buffer + 0x470, "retk_export", sizeof("retk_export"));

    /* Import directory at RVA 0x2100 (file 0x500). */
    retk_put32(buffer + 0x500, 0x2140u);  /* original first thunk */
    retk_put32(buffer + 0x500 + 12, 0x2180u); /* module name */
    retk_put32(buffer + 0x500 + 16, 0x2160u); /* first thunk (IAT) */
    /* Second descriptor stays all zero: terminator. */
    retk_put64(buffer + 0x540, 0x21a0u); /* ILT entry */
    retk_put64(buffer + 0x560, 0x21a0u); /* IAT entry */
    memcpy(buffer + 0x580, "retk_lib.dll", sizeof("retk_lib.dll"));
    retk_put16(buffer + 0x5a0, 0); /* hint */
    memcpy(buffer + 0x5a2, "retk_import", sizeof("retk_import"));

    /* COFF string table: 4-byte size followed by the long section name. */
    retk_put32(buffer + 0x700, 15u);
    memcpy(buffer + 0x704, "retk_rdata", sizeof("retk_rdata"));
}

static void retk_build_pe32(uint8_t *buffer, size_t size)
{
    const uint32_t coff = 0x44u;
    const uint32_t optional = 0x58u;
    const uint32_t section_table = optional + 0xe0u;

    memset(buffer, 0, size);
    buffer[0] = 'M';
    buffer[1] = 'Z';
    retk_put32(buffer + 0x3c, 0x40u);
    memcpy(buffer + 0x40, "PE\0\0", 4);

    retk_put16(buffer + coff, 0x014cu); /* I386 */
    retk_put16(buffer + coff + 2, 1);   /* sections */
    retk_put16(buffer + coff + 16, 0xe0u);

    retk_put16(buffer + optional, 0x010bu); /* PE32 */
    retk_put32(buffer + optional + 16, 0x1000u);
    retk_put32(buffer + optional + 28, 0x00400000u); /* image base */
    retk_put32(buffer + optional + 32, 0x1000u);
    retk_put32(buffer + optional + 36, 0x200u);
    retk_put32(buffer + optional + 56, 0x2000u);
    retk_put32(buffer + optional + 60, 0x200u);
    retk_put32(buffer + optional + 92, 0); /* no data directories */

    retk_put_section(buffer + section_table, ".text", 0x100u, 0x1000u, 0x200u,
                     RETK_PE32_TEXT_OFFSET, 0x60000020u);
    buffer[RETK_PE32_TEXT_OFFSET] = 0xc3;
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

int main(void)
{
    retk_config_t config;
    retk_context_t *ctx = NULL;
    retk_binary_t *binary = NULL;
    uint8_t image[RETK_PE_FIXTURE_SIZE];
    uint8_t bytes[8];
    size_t read_count = 0;
    char good_path[96];
    char bad_path[96];
    retk_format_t format = RETK_FORMAT_UNKNOWN;
    retk_arch_t arch = RETK_ARCH_UNKNOWN;
    uint64_t entry = 0;
    size_t index;
    int found_text = 0;
    int found_long_name = 0;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.worker_count = 1;

    RETK_REQUIRE(retk_initialize(&config, &ctx) == RETK_OK);

    (void)snprintf(good_path, sizeof(good_path), "retk_pe_%ld.bin",
                   RETK_TEST_PID);
    (void)snprintf(bad_path, sizeof(bad_path), "retk_pe_bad_%ld.bin",
                   RETK_TEST_PID);

    /* PE32+ with exports, imports and a COFF long section name. */
    retk_build_pe64(image, sizeof(image));
    RETK_REQUIRE(retk_write_file(good_path, image, sizeof(image)));
    RETK_REQUIRE(retk_binary_open(ctx, good_path, &binary) == RETK_OK);

    RETK_CHECK(retk_binary_format(binary, &format) == RETK_OK);
    RETK_CHECK(format == RETK_FORMAT_PE);
    RETK_CHECK(retk_binary_arch(binary, &arch) == RETK_OK);
    RETK_CHECK(arch == RETK_ARCH_X86_64);
    RETK_CHECK(retk_binary_entry(binary, &entry) == RETK_OK);
    RETK_CHECK(entry == 0x140001000u);

    RETK_CHECK(retk_binary_read(binary, 0x140001000u, bytes, 1u,
                                &read_count) == RETK_OK);
    RETK_CHECK(read_count == 1u);
    RETK_CHECK(bytes[0] == 0xc3u);

    RETK_CHECK(retk_binary_section_count(binary) == 2u);
    for (index = 0; index < retk_binary_section_count(binary); index++) {
        retk_section_t section;

        RETK_REQUIRE(retk_binary_section_at(binary, index, &section) == RETK_OK);
        if (strcmp(section.name, ".text") == 0) {
            found_text = 1;
            RETK_CHECK(section.va == 0x140001000u);
            RETK_CHECK(section.offset == RETK_PE_TEXT_CODE_OFFSET);
            RETK_CHECK(section.size == 0x200u);
            RETK_CHECK(section.flags == 0x60000020u);
        }
        if (strcmp(section.name, "retk_rdata") == 0) {
            found_long_name = 1;
            RETK_CHECK(section.va == 0x140002000u);
            RETK_CHECK(section.offset == RETK_PE_RDATA_OFFSET);
        }
    }
    RETK_CHECK(found_text);
    RETK_CHECK(found_long_name);

    RETK_CHECK(retk_binary_symbol_count(binary) == 1u);
    {
        retk_symbol_t symbol;

        RETK_REQUIRE(retk_binary_symbol_at(binary, 0, &symbol) == RETK_OK);
        RETK_CHECK(strcmp(symbol.name, "retk_export") == 0);
        RETK_CHECK(symbol.va == 0x140001000u);
        RETK_CHECK(symbol.size == 0u);
        RETK_CHECK(symbol.kind == RETK_SYMBOL_NOTYPE);
        RETK_CHECK(symbol.binding == 1u);
        RETK_CHECK(symbol.section_index == 1u);
    }

    RETK_CHECK(retk_binary_import_count(binary) == 1u);
    {
        retk_import_t import;

        RETK_REQUIRE(retk_binary_import_at(binary, 0, &import) == RETK_OK);
        RETK_CHECK(strcmp(import.module, "retk_lib.dll") == 0);
        RETK_CHECK(import.name != NULL);
        RETK_CHECK(strcmp(import.name, "retk_import") == 0);
        RETK_CHECK(import.iat_va == 0x140002160u);
        RETK_CHECK(import.by_ordinal == 0u);
        RETK_CHECK(retk_binary_import_at(binary, 1, &import) ==
                   RETK_E_NOT_FOUND);
    }

    retk_binary_close(binary);
    binary = NULL;

    /* PE32: 32-bit optional header and image base. */
    retk_build_pe32(image, RETK_PE32_FIXTURE_SIZE);
    RETK_REQUIRE(retk_write_file(bad_path, image, RETK_PE32_FIXTURE_SIZE));
    RETK_REQUIRE(retk_binary_open(ctx, bad_path, &binary) == RETK_OK);
    RETK_CHECK(retk_binary_arch(binary, &arch) == RETK_OK);
    RETK_CHECK(arch == RETK_ARCH_X86);
    RETK_CHECK(retk_binary_entry(binary, &entry) == RETK_OK);
    RETK_CHECK(entry == 0x00401000u);
    RETK_CHECK(retk_binary_section_count(binary) == 1u);
    RETK_CHECK(retk_binary_symbol_count(binary) == 0u);
    RETK_CHECK(retk_binary_import_count(binary) == 0u);
    RETK_CHECK(retk_binary_read(binary, 0x00401000u, bytes, 1u,
                                &read_count) == RETK_OK);
    RETK_CHECK(read_count == 1u);
    RETK_CHECK(bytes[0] == 0xc3u);
    retk_binary_close(binary);
    binary = NULL;

    /* 32-bit optional magic paired with AMD64 is rejected. */
    retk_build_pe32(image, RETK_PE32_FIXTURE_SIZE);
    retk_put16(image + 0x44, 0x8664u);
    RETK_REQUIRE(retk_write_file(bad_path, image, RETK_PE32_FIXTURE_SIZE));
    RETK_CHECK(retk_binary_open(ctx, bad_path, &binary) == RETK_E_ARCH);
    RETK_CHECK(binary == NULL);

    /* Bad MZ offset fails as a format error. */
    retk_build_pe64(image, sizeof(image));
    retk_put32(image + 0x3c, 0x7fff0u);
    RETK_REQUIRE(retk_write_file(bad_path, image, sizeof(image)));
    RETK_CHECK(retk_binary_open(ctx, bad_path, &binary) == RETK_E_FORMAT);
    RETK_CHECK(binary == NULL);

    (void)remove(good_path);
    (void)remove(bad_path);
    retk_shutdown(ctx);
    RETK_TEST_END();
}
