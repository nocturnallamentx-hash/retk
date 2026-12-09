/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

#define RETK_FIXTURE_SIZE 0x800u
#define RETK_CODE_OFFSET 0x100u
#define RETK_CODE_SIZE 0x20u

#define RETK_SYMTAB_OFFSET 0x200u
#define RETK_STRTAB_OFFSET 0x240u
#define RETK_STRTAB_SIZE 12u
#define RETK_SHSTRTAB_OFFSET 0x250u
#define RETK_SHSTRTAB_SIZE 33u
#define RETK_SHDR_OFFSET 0x300u
#define RETK_SHDR_COUNT 5u

#define RETK_ELF32_ENTRY 0x8048000u

static const uint8_t retk_test_code[RETK_CODE_SIZE] = {
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10,
    0x48, 0x8d, 0x3d, 0x00, 0x00, 0x00, 0x00, 0xe8,
    0x00, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xc9, 0xc3,
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90
};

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

static void retk_put_section(uint8_t *p, uint32_t name, uint32_t type,
                             uint64_t flags, uint64_t addr, uint64_t offset,
                             uint64_t size, uint32_t link, uint32_t info,
                             uint64_t align, uint64_t entsize)
{
    retk_put32(p, name);
    retk_put32(p + 4, type);
    retk_put64(p + 8, flags);
    retk_put64(p + 16, addr);
    retk_put64(p + 24, offset);
    retk_put64(p + 32, size);
    retk_put32(p + 40, link);
    retk_put32(p + 44, info);
    retk_put64(p + 48, align);
    retk_put64(p + 56, entsize);
}

static void retk_put_symbol(uint8_t *p, uint32_t name, uint8_t info,
                            uint16_t section, uint64_t value, uint64_t size)
{
    retk_put32(p, name);
    p[4] = info;
    p[5] = 0;
    retk_put16(p + 6, section);
    retk_put64(p + 8, value);
    retk_put64(p + 16, size);
}

static void retk_build_elf(uint8_t *buffer, size_t size)
{
    static const char section_names[] =
        "\0.text\0.symtab\0.strtab\0.shstrtab";
    static const char symbol_name[] = "retk_entry";
    uint8_t *shdr;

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
    retk_put64(buffer + 40, RETK_SHDR_OFFSET);
    retk_put16(buffer + 52, 64); /* e_ehsize */
    retk_put16(buffer + 54, 56); /* e_phentsize */
    retk_put16(buffer + 56, 1);  /* e_phnum */
    retk_put16(buffer + 58, 64); /* e_shentsize */
    retk_put16(buffer + 60, RETK_SHDR_COUNT);
    retk_put16(buffer + 62, 4); /* e_shstrndx */

    /* Program header: one PT_LOAD with 0x20 file-backed bytes. */
    retk_put32(buffer + 64, 1); /* PT_LOAD */
    retk_put32(buffer + 68, 5);
    retk_put64(buffer + 72, RETK_CODE_OFFSET);
    retk_put64(buffer + 80, 0x400000u);
    retk_put64(buffer + 88, 0x400000u);
    retk_put64(buffer + 96, RETK_CODE_SIZE);
    retk_put64(buffer + 104, 0x100u);
    retk_put64(buffer + 112, 0x1000u);

    memcpy(buffer + RETK_CODE_OFFSET, retk_test_code,
           sizeof(retk_test_code));

    /* .symtab: null entry plus one global function. */
    retk_put_symbol(buffer + RETK_SYMTAB_OFFSET, 0, 0, 0, 0, 0);
    retk_put_symbol(buffer + RETK_SYMTAB_OFFSET + 24, 1, 0x12, 1, 0x400000u,
                    0x20u);

    /* .strtab: \0retk_entry\0 */
    memcpy(buffer + RETK_STRTAB_OFFSET + 1, symbol_name, sizeof(symbol_name));

    /* .shstrtab is addressed by name offsets inside the section headers. */
    memcpy(buffer + RETK_SHSTRTAB_OFFSET, section_names, sizeof(section_names));

    shdr = buffer + RETK_SHDR_OFFSET;
    /* Section 0 stays all zeroes (SHT_NULL). */
    retk_put_section(shdr + 64, 1, 1, 0x6u, 0x400000u, RETK_CODE_OFFSET,
                     RETK_CODE_SIZE, 0, 0, 16, 0);
    retk_put_section(shdr + 128, 7, 2, 0, 0, RETK_SYMTAB_OFFSET, 48u, 3, 1, 8,
                     24);
    retk_put_section(shdr + 192, 15, 3, 0, 0, RETK_STRTAB_OFFSET,
                     RETK_STRTAB_SIZE, 0, 0, 1, 0);
    retk_put_section(shdr + 256, 23, 3, 0, 0, RETK_SHSTRTAB_OFFSET,
                     RETK_SHSTRTAB_SIZE, 0, 0, 1, 0);
}

static void retk_put_section32(uint8_t *p, uint32_t name, uint32_t type,
                               uint32_t flags, uint32_t addr, uint32_t offset,
                               uint32_t size, uint32_t link, uint32_t info,
                               uint32_t align, uint32_t entsize)
{
    retk_put32(p, name);
    retk_put32(p + 4, type);
    retk_put32(p + 8, flags);
    retk_put32(p + 12, addr);
    retk_put32(p + 16, offset);
    retk_put32(p + 20, size);
    retk_put32(p + 24, link);
    retk_put32(p + 28, info);
    retk_put32(p + 32, align);
    retk_put32(p + 36, entsize);
}

static void retk_put_symbol32(uint8_t *p, uint32_t name, uint32_t value,
                              uint32_t size, uint8_t info, uint16_t section)
{
    retk_put32(p, name);
    retk_put32(p + 4, value);
    retk_put32(p + 8, size);
    p[12] = info;
    p[13] = 0;
    retk_put16(p + 14, section);
}

static void retk_build_elf32(uint8_t *buffer, size_t size)
{
    static const char section_names[] =
        "\0.text\0.symtab\0.strtab\0.shstrtab";
    static const char symbol_name[] = "retk_entry";
    uint8_t *shdr;

    memset(buffer, 0, size);
    memcpy(buffer, "\x7f" "ELF", 4);
    buffer[4] = 1; /* ELFCLASS32 */
    buffer[5] = 1; /* ELFDATA2LSB */
    buffer[6] = 1; /* EV_CURRENT */

    retk_put16(buffer + 16, 2);  /* ET_EXEC */
    retk_put16(buffer + 18, 3);  /* EM_386 */
    retk_put32(buffer + 20, 1);  /* e_version */
    retk_put32(buffer + 24, RETK_ELF32_ENTRY);
    retk_put32(buffer + 28, 52); /* e_phoff */
    retk_put32(buffer + 32, RETK_SHDR_OFFSET);
    retk_put32(buffer + 36, 0);  /* e_flags */
    retk_put16(buffer + 40, 52); /* e_ehsize */
    retk_put16(buffer + 42, 32); /* e_phentsize */
    retk_put16(buffer + 44, 1);  /* e_phnum */
    retk_put16(buffer + 46, 40); /* e_shentsize */
    retk_put16(buffer + 48, RETK_SHDR_COUNT);
    retk_put16(buffer + 50, 4); /* e_shstrndx */

    /* Program header at offset 52. */
    retk_put32(buffer + 52, 1); /* PT_LOAD */
    retk_put32(buffer + 56, RETK_CODE_OFFSET);
    retk_put32(buffer + 60, RETK_ELF32_ENTRY);
    retk_put32(buffer + 64, RETK_ELF32_ENTRY);
    retk_put32(buffer + 68, RETK_CODE_SIZE);
    retk_put32(buffer + 72, 0x100u);
    retk_put32(buffer + 76, 5);
    retk_put32(buffer + 80, 0x1000u);

    memcpy(buffer + RETK_CODE_OFFSET, retk_test_code,
           sizeof(retk_test_code));

    /* .symtab: two 16-byte entries; only the global function is named. */
    retk_put_symbol32(buffer + RETK_SYMTAB_OFFSET, 0, 0, 0, 0, 0);
    retk_put_symbol32(buffer + RETK_SYMTAB_OFFSET + 16, 1, RETK_ELF32_ENTRY,
                      RETK_CODE_SIZE, 0x12, 1);

    memcpy(buffer + RETK_STRTAB_OFFSET + 1, symbol_name, sizeof(symbol_name));
    memcpy(buffer + RETK_SHSTRTAB_OFFSET, section_names, sizeof(section_names));

    shdr = buffer + RETK_SHDR_OFFSET;
    retk_put_section32(shdr + 40, 1, 1, 0x6u, RETK_ELF32_ENTRY,
                       RETK_CODE_OFFSET, RETK_CODE_SIZE, 0, 0, 16, 0);
    retk_put_section32(shdr + 80, 7, 2, 0, 0, RETK_SYMTAB_OFFSET, 32u, 3, 1, 8,
                       16);
    retk_put_section32(shdr + 120, 15, 3, 0, 0, RETK_STRTAB_OFFSET,
                       RETK_STRTAB_SIZE, 0, 0, 1, 0);
    retk_put_section32(shdr + 160, 23, 3, 0, 0, RETK_SHSTRTAB_OFFSET,
                       RETK_SHSTRTAB_SIZE, 0, 0, 1, 0);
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
    uint8_t image[RETK_FIXTURE_SIZE];
    uint8_t bytes[16];
    size_t read_count = 0;
    char good_path[96];
    char bad_path[96];
    retk_format_t format = RETK_FORMAT_UNKNOWN;
    retk_arch_t arch = RETK_ARCH_UNKNOWN;
    uint64_t entry = 0;
    size_t index;
    int found_text = 0;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.worker_count = 1;

    RETK_REQUIRE(retk_initialize(&config, &ctx) == RETK_OK);

    (void)snprintf(good_path, sizeof(good_path), "retk_loader_%ld.bin",
                   RETK_TEST_PID);
    (void)snprintf(bad_path, sizeof(bad_path), "retk_loader_bad_%ld.bin",
                   RETK_TEST_PID);

    retk_build_elf(image, sizeof(image));
    RETK_REQUIRE(retk_write_file(good_path, image, sizeof(image)));

    RETK_REQUIRE(retk_binary_open(ctx, good_path, &binary) == RETK_OK);
    RETK_CHECK(retk_binary_format(binary, &format) == RETK_OK);
    RETK_CHECK(format == RETK_FORMAT_ELF);
    RETK_CHECK(retk_binary_arch(binary, &arch) == RETK_OK);
    RETK_CHECK(arch == RETK_ARCH_X86_64);
    RETK_CHECK(retk_binary_entry(binary, &entry) == RETK_OK);
    RETK_CHECK(entry == 0x400000u);
    RETK_CHECK(retk_binary_path(binary) != NULL);
    RETK_CHECK(strcmp(retk_binary_path(binary), good_path) == 0);

    RETK_CHECK(retk_binary_read(binary, 0x400000u, bytes, 4u, &read_count) ==
               RETK_OK);
    RETK_CHECK(read_count == 4u);
    RETK_CHECK(bytes[0] == 0x55u && bytes[1] == 0x48u && bytes[2] == 0x89u &&
               bytes[3] == 0xe5u);

    /* Request crosses the file-backed end of the segment: truncate, not fail. */
    RETK_CHECK(retk_binary_read(binary, 0x40001Cu, bytes, 8u, &read_count) ==
               RETK_OK);
    RETK_CHECK(read_count == 4u);

    /* .bss is inside memsz but outside filesz: no file bytes to serve. */
    RETK_CHECK(retk_binary_read(binary, 0x400030u, bytes, 4u, &read_count) ==
               RETK_E_NOT_FOUND);
    RETK_CHECK(read_count == 0u);
    RETK_CHECK(retk_last_error()->has_address == 1);
    RETK_CHECK(retk_last_error()->address == 0x400030u);

    RETK_CHECK(retk_binary_read(binary, 0x500000u, bytes, 4u, &read_count) ==
               RETK_E_NOT_FOUND);

    /* Section table and names. */
    RETK_CHECK(retk_binary_section_count(binary) == RETK_SHDR_COUNT);
    for (index = 0; index < retk_binary_section_count(binary); index++) {
        retk_section_t section;

        RETK_REQUIRE(retk_binary_section_at(binary, index, &section) == RETK_OK);
        RETK_CHECK(section.name != NULL);
        if (strcmp(section.name, ".text") == 0) {
            found_text = 1;
            RETK_CHECK(section.va == 0x400000u);
            RETK_CHECK(section.offset == RETK_CODE_OFFSET);
            RETK_CHECK(section.size == RETK_CODE_SIZE);
            RETK_CHECK(section.type == 1u);
            RETK_CHECK((section.flags & 0x6u) == 0x6u);
        }
    }
    RETK_CHECK(found_text);

    /* Symbols: one global function at the text address. */
    RETK_CHECK(retk_binary_symbol_count(binary) == 1u);
    {
        retk_symbol_t symbol;

        RETK_REQUIRE(retk_binary_symbol_at(binary, 0, &symbol) == RETK_OK);
        RETK_CHECK(symbol.name != NULL);
        RETK_CHECK(strcmp(symbol.name, "retk_entry") == 0);
        RETK_CHECK(symbol.va == 0x400000u);
        RETK_CHECK(symbol.size == RETK_CODE_SIZE);
        RETK_CHECK(symbol.kind == RETK_SYMBOL_FUNCTION);
        RETK_CHECK(symbol.binding == 1u);
        RETK_CHECK(symbol.section_index == 1u);

        RETK_CHECK(retk_binary_symbol_at(binary, 1, &symbol) ==
                   RETK_E_NOT_FOUND);
    }

    {
        retk_section_t section;

        RETK_CHECK(retk_binary_section_at(binary, RETK_SHDR_COUNT, &section) ==
                   RETK_E_NOT_FOUND);
        RETK_CHECK(retk_binary_section_at(NULL, 0, &section) ==
                   RETK_E_INVALID_ARGUMENT);
        RETK_CHECK(retk_binary_section_at(binary, 0, NULL) ==
                   RETK_E_INVALID_ARGUMENT);
    }

    retk_binary_close(binary);
    binary = NULL;

    /* ELF32 image: 32-bit headers, section table and symbol. */
    retk_build_elf32(image, sizeof(image));
    RETK_REQUIRE(retk_write_file(good_path, image, sizeof(image)));
    RETK_REQUIRE(retk_binary_open(ctx, good_path, &binary) == RETK_OK);
    RETK_CHECK(retk_binary_arch(binary, &arch) == RETK_OK);
    RETK_CHECK(arch == RETK_ARCH_X86);
    RETK_CHECK(retk_binary_entry(binary, &entry) == RETK_OK);
    RETK_CHECK(entry == RETK_ELF32_ENTRY);
    RETK_CHECK(retk_binary_read(binary, RETK_ELF32_ENTRY, bytes, 4u,
                                &read_count) == RETK_OK);
    RETK_CHECK(read_count == 4u);
    RETK_CHECK(bytes[0] == 0x55u && bytes[1] == 0x48u);
    RETK_CHECK(retk_binary_symbol_count(binary) == 1u);
    {
        retk_symbol_t symbol;

        RETK_REQUIRE(retk_binary_symbol_at(binary, 0, &symbol) == RETK_OK);
        RETK_CHECK(strcmp(symbol.name, "retk_entry") == 0);
        RETK_CHECK(symbol.va == RETK_ELF32_ENTRY);
        RETK_CHECK(symbol.size == RETK_CODE_SIZE);
        RETK_CHECK(symbol.kind == RETK_SYMBOL_FUNCTION);
        RETK_CHECK(symbol.binding == 1u);
    }
    found_text = 0;
    for (index = 0; index < retk_binary_section_count(binary); index++) {
        retk_section_t section;

        RETK_REQUIRE(retk_binary_section_at(binary, index, &section) == RETK_OK);
        if (strcmp(section.name, ".text") == 0) {
            found_text = 1;
            RETK_CHECK(section.va == RETK_ELF32_ENTRY);
            RETK_CHECK(section.offset == RETK_CODE_OFFSET);
            RETK_CHECK(section.size == RETK_CODE_SIZE);
        }
    }
    RETK_CHECK(found_text);
    retk_binary_close(binary);
    binary = NULL;

    /* Class 32 paired with a 64-bit machine type is rejected. */
    retk_build_elf32(image, sizeof(image));
    retk_put16(image + 18, 62);
    RETK_REQUIRE(retk_write_file(bad_path, image, sizeof(image)));
    RETK_CHECK(retk_binary_open(ctx, bad_path, &binary) == RETK_E_ARCH);
    RETK_CHECK(binary == NULL);

    /* A stripped image (no section table) still opens and yields no views. */
    retk_build_elf(image, sizeof(image));
    retk_put64(image + 40, 0);
    retk_put16(image + 60, 0);
    retk_put16(image + 62, 0);
    RETK_REQUIRE(retk_write_file(bad_path, image, sizeof(image)));
    RETK_REQUIRE(retk_binary_open(ctx, bad_path, &binary) == RETK_OK);
    RETK_CHECK(retk_binary_section_count(binary) == 0u);
    RETK_CHECK(retk_binary_symbol_count(binary) == 0u);
    retk_binary_close(binary);
    binary = NULL;

    /* Section header table that runs past the end of the file fails closed. */
    retk_build_elf(image, sizeof(image));
    retk_put64(image + 40, RETK_FIXTURE_SIZE - 0x10u);
    RETK_REQUIRE(retk_write_file(bad_path, image, sizeof(image)));
    RETK_CHECK(retk_binary_open(ctx, bad_path, &binary) == RETK_E_FORMAT);
    RETK_CHECK(binary == NULL);

    /* Bad magic still fails as a format error. */
    retk_build_elf(image, sizeof(image));
    image[0] = 0;
    RETK_REQUIRE(retk_write_file(bad_path, image, sizeof(image)));
    RETK_CHECK(retk_binary_open(ctx, bad_path, &binary) == RETK_E_FORMAT);
    RETK_CHECK(binary == NULL);

    RETK_CHECK(retk_binary_open(ctx, "retk_file_that_does_not_exist.bin",
                                &binary) == RETK_E_IO);
    RETK_CHECK(binary == NULL);

    RETK_CHECK(retk_binary_open(ctx, NULL, &binary) == RETK_E_INVALID_ARGUMENT);

    (void)remove(good_path);
    (void)remove(bad_path);
    retk_shutdown(ctx);
    RETK_TEST_END();
}
