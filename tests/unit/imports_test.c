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

#define RETK_IMP_ELF64_SIZE 0x800u
#define RETK_IMP_ELF32_SIZE 0x600u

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

static void retk_put_shdr64(uint8_t *p, uint32_t name, uint32_t type,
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

static void retk_put_shdr32(uint8_t *p, uint32_t name, uint32_t type,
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

static void retk_put_sym64(uint8_t *p, uint32_t name, uint8_t info,
                           uint16_t section, uint64_t value, uint64_t size)
{
    retk_put32(p, name);
    p[4] = info;
    p[5] = 0;
    retk_put16(p + 6, section);
    retk_put64(p + 8, value);
    retk_put64(p + 16, size);
}

static void retk_put_sym32(uint8_t *p, uint32_t name, uint8_t info,
                           uint16_t section, uint32_t value, uint32_t size)
{
    retk_put32(p, name);
    retk_put32(p + 4, value);
    retk_put32(p + 8, size);
    p[12] = info;
    p[13] = 0;
    retk_put16(p + 14, section);
}

static void retk_put_rela64(uint8_t *p, uint64_t offset, uint32_t symbol,
                            uint32_t type)
{
    retk_put64(p, offset);
    retk_put64(p + 8, ((uint64_t)symbol << 32) | (uint64_t)type);
    retk_put64(p + 16, 0);
}

static void retk_put_rel32(uint8_t *p, uint32_t offset, uint32_t symbol,
                           uint32_t type)
{
    retk_put32(p, offset);
    retk_put32(p + 4, (symbol << 8) | type);
}

#define RETK_TXT64 0x100u
#define RETK_DYNSYM64 0x200u
#define RETK_DYNSTR64 0x280u
#define RETK_RELA64 0x300u
#define RETK_SHSTR64 0x400u
#define RETK_SHDR64 0x500u

#define RETK_TXT32 0x100u
#define RETK_DYNSYM32 0x180u
#define RETK_DYNSTR32 0x1e0u
#define RETK_REL32 0x280u
#define RETK_SHSTR32 0x300u
#define RETK_SHDR32 0x340u

static void retk_build_elf64(uint8_t *buffer, size_t size)
{
    static const char dynstr[] =
        "\0puts\0printf\0local_helper\0defined_global";
    static const char shstr[] =
        "\0.text\0.dynsym\0.dynstr\0.rela.plt\0.shstrtab";
    uint8_t *symtab = buffer + RETK_DYNSYM64;
    uint8_t *rela = buffer + RETK_RELA64;
    uint8_t *shdr = buffer + RETK_SHDR64;

    memset(buffer, 0, size);
    memcpy(buffer, "\x7f" "ELF", 4);
    buffer[4] = 2;
    buffer[5] = 1;
    buffer[6] = 1;
    retk_put16(buffer + 16, 3);  /* ET_DYN */
    retk_put16(buffer + 18, 62); /* EM_X86_64 */
    retk_put32(buffer + 20, 1);
    retk_put64(buffer + 24, 0x400000u);
    retk_put64(buffer + 32, 64);
    retk_put64(buffer + 40, RETK_SHDR64);
    retk_put16(buffer + 52, 64);
    retk_put16(buffer + 54, 56);
    retk_put16(buffer + 56, 1);
    retk_put16(buffer + 58, 64);
    retk_put16(buffer + 60, 6);
    retk_put16(buffer + 62, 5);

    retk_put32(buffer + 64, 1); /* PT_LOAD */
    retk_put32(buffer + 68, 5);
    retk_put64(buffer + 72, RETK_TXT64);
    retk_put64(buffer + 80, 0x400000u);
    retk_put64(buffer + 88, 0x400000u);
    retk_put64(buffer + 96, 0x100u);
    retk_put64(buffer + 104, 0x100u);
    retk_put64(buffer + 112, 0x1000u);

    /* 5 dynamic symbols: null, puts (undef), printf (undef), local, global. */
    retk_put_sym64(symtab + 24, 1, 0x12, 0, 0, 0);  /* puts */
    retk_put_sym64(symtab + 48, 6, 0x12, 0, 0, 0);  /* printf */
    retk_put_sym64(symtab + 72, 13, 0x02, 1, 0x400000u, 8); /* local_helper */
    retk_put_sym64(symtab + 96, 26, 0x12, 1, 0x400010u, 8); /* defined */

    memcpy(buffer + RETK_DYNSTR64, dynstr, sizeof(dynstr));

    retk_put_rela64(rela, 0x600ff0u, 1, 7);      /* puts JUMP_SLOT */
    retk_put_rela64(rela + 24, 0x600ff8u, 2, 7); /* printf JUMP_SLOT */
    retk_put_rela64(rela + 48, 0x601000u, 4, 6); /* GLOB_DAT: ignored */

    memcpy(buffer + RETK_SHSTR64, shstr, sizeof(shstr));

    retk_put_shdr64(shdr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    retk_put_shdr64(shdr + 64, 1, 1, 0x6, 0x400000u, RETK_TXT64, 0x10u, 0, 0,
                    16, 0);
    retk_put_shdr64(shdr + 128, 7, 11, 0x2, 0x400200u, RETK_DYNSYM64, 120u,
                    3, 1, 8, 24);
    retk_put_shdr64(shdr + 192, 15, 3, 0x2, 0, RETK_DYNSTR64,
                    sizeof(dynstr), 0, 0, 1, 0);
    retk_put_shdr64(shdr + 256, 23, 4, 0x2, 0, RETK_RELA64, 72u, 2, 0, 8,
                    24);
    retk_put_shdr64(shdr + 320, 33, 3, 0x2, 0, RETK_SHSTR64, sizeof(shstr),
                    0, 0, 1, 0);
}

static void retk_build_elf32(uint8_t *buffer, size_t size)
{
    static const char dynstr[] = "\0strlen\0defined_local";
    static const char shstr[] = "\0.text\0.dynsym\0.dynstr\0.rel.plt\0.shstrtab";
    uint8_t *symtab = buffer + RETK_DYNSYM32;
    uint8_t *rel = buffer + RETK_REL32;
    uint8_t *shdr = buffer + RETK_SHDR32;

    memset(buffer, 0, size);
    memcpy(buffer, "\x7f" "ELF", 4);
    buffer[4] = 1;
    buffer[5] = 1;
    buffer[6] = 1;
    retk_put16(buffer + 16, 2); /* ET_EXEC */
    retk_put16(buffer + 18, 3); /* EM_386 */
    retk_put32(buffer + 20, 1);
    retk_put32(buffer + 24, 0x8048000u);
    retk_put32(buffer + 28, 52);
    retk_put32(buffer + 32, RETK_SHDR32);
    retk_put16(buffer + 40, 52);
    retk_put16(buffer + 42, 32);
    retk_put16(buffer + 44, 1);
    retk_put16(buffer + 46, 40);
    retk_put16(buffer + 48, 6);
    retk_put16(buffer + 50, 5);

    retk_put32(buffer + 52, 1); /* PT_LOAD */
    retk_put32(buffer + 56, RETK_TXT32);
    retk_put32(buffer + 60, 0x8048000u);
    retk_put32(buffer + 64, 0x8048000u);
    retk_put32(buffer + 68, 0x80u);
    retk_put32(buffer + 72, 0x80u);
    retk_put32(buffer + 76, 5);
    retk_put32(buffer + 80, 0x1000u);

    /* 3 symbols: null, strlen (undef), defined_local. */
    retk_put_sym32(symtab + 16, 1, 0x12, 0, 0, 0);
    retk_put_sym32(symtab + 32, 8, 0x02, 1, 0x8048000u, 4);

    memcpy(buffer + RETK_DYNSTR32, dynstr, sizeof(dynstr));
    retk_put_rel32(rel, 0x8049000u, 1, 7); /* strlen JUMP_SLOT */

    memcpy(buffer + RETK_SHSTR32, shstr, sizeof(shstr));

    retk_put_shdr32(shdr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    retk_put_shdr32(shdr + 40, 1, 1, 0x6, 0x8048000u, RETK_TXT32, 0x10u, 0,
                    0, 16, 0);
    retk_put_shdr32(shdr + 80, 7, 11, 0x2, 0x8048180u, RETK_DYNSYM32, 48u, 3,
                    1, 4, 16);
    retk_put_shdr32(shdr + 120, 15, 3, 0x2, 0, RETK_DYNSTR32, sizeof(dynstr),
                    0, 0, 1, 0);
    retk_put_shdr32(shdr + 160, 23, 9, 0x2, 0, RETK_REL32, 8u, 2, 0, 4, 8);
    retk_put_shdr32(shdr + 200, 32, 3, 0x2, 0, RETK_SHSTR32, sizeof(shstr), 0,
                    0, 1, 0);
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
    uint8_t image[RETK_IMP_ELF64_SIZE];
    char path[96];
    retk_import_t item;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.worker_count = 1;
    RETK_REQUIRE(retk_initialize(&config, &ctx) == RETK_OK);

    (void)snprintf(path, sizeof(path), "retk_imp64_%ld.elf", RETK_TEST_PID);
    retk_build_elf64(image, sizeof(image));
    RETK_REQUIRE(retk_write_file(path, image, sizeof(image)));
    RETK_REQUIRE(retk_binary_open(ctx, path, &binary) == RETK_OK);

    RETK_CHECK(retk_binary_import_count(binary) == 2u);
    RETK_REQUIRE(retk_binary_import_at(binary, 0, &item) == RETK_OK);
    RETK_CHECK(strcmp(item.name, "printf") == 0);
    RETK_CHECK(item.module == NULL);
    RETK_CHECK(item.iat_va == 0x600ff8u);
    RETK_CHECK(item.by_ordinal == 0u);
    RETK_CHECK(item.ordinal == 0u);
    RETK_REQUIRE(retk_binary_import_at(binary, 1, &item) == RETK_OK);
    RETK_CHECK(strcmp(item.name, "puts") == 0);
    RETK_CHECK(item.iat_va == 0x600ff0u);
    RETK_CHECK(retk_binary_import_at(binary, 2, &item) == RETK_E_NOT_FOUND);
    retk_binary_close(binary);
    binary = NULL;

    (void)snprintf(path, sizeof(path), "retk_imp32_%ld.elf", RETK_TEST_PID);
    retk_build_elf32(image, RETK_IMP_ELF32_SIZE);
    RETK_REQUIRE(retk_write_file(path, image, RETK_IMP_ELF32_SIZE));
    RETK_REQUIRE(retk_binary_open(ctx, path, &binary) == RETK_OK);

    RETK_CHECK(retk_binary_import_count(binary) == 1u);
    RETK_REQUIRE(retk_binary_import_at(binary, 0, &item) == RETK_OK);
    RETK_CHECK(strcmp(item.name, "strlen") == 0);
    RETK_CHECK(item.iat_va == 0x8049000u);
    retk_binary_close(binary);

    (void)remove(path);
    {
        char path64[96];

        (void)snprintf(path64, sizeof(path64), "retk_imp64_%ld.elf",
                       RETK_TEST_PID);
        (void)remove(path64);
    }
    retk_shutdown(ctx);
    RETK_TEST_END();
}
