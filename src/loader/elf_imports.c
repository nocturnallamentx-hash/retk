/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "loader/elf_internal.h"
#include "loader/internal.h"

#define RETK_ELF_SHT_RELA 4u
#define RETK_ELF_SHT_REL 9u

#define RETK_ELF_R_RELA64_SIZE 24u
#define RETK_ELF_R_REL64_SIZE 16u
#define RETK_ELF_R_RELA32_SIZE 12u
#define RETK_ELF_R_REL32_SIZE 8u

#define RETK_ELF_R_386_JMP_SLOT 7u
#define RETK_ELF_R_X86_64_JUMP_SLOT 7u
#define RETK_ELF_R_AARCH64_JUMP_SLOT 1026u

/*
 * Minimal section header view. The loader keeps one concern per file; the
 * richer view in elf_sections.c stays private to that parser.
 */
typedef struct {
    uint32_t type;
    uint64_t offset;
    uint64_t size;
    uint32_t link;
    uint32_t info;
    uint64_t entsize;
} retk_elf_rel_shdr_t;

typedef struct {
    const char *name;
    uint64_t    iat_va; /* 0 when no JUMP_SLOT relocation was found */
} retk_elf_import_seed_t;

static retk_status_t retk_elf_rel_header(const uint8_t *entry, uint8_t elf_class,
                                         uint8_t little_endian,
                                         retk_elf_rel_shdr_t *out)
{
    out->type = retk_elf_rd32_order(entry + 4, little_endian);
    if (elf_class == RETK_ELF_CLASS64) {
        out->offset = retk_elf_rd64_order(entry + 24, little_endian);
        out->size = retk_elf_rd64_order(entry + 32, little_endian);
        out->link = retk_elf_rd32_order(entry + 40, little_endian);
        out->info = retk_elf_rd32_order(entry + 44, little_endian);
        out->entsize = retk_elf_rd64_order(entry + 56, little_endian);
    } else {
        out->offset = retk_elf_rd32_order(entry + 16, little_endian);
        out->size = retk_elf_rd32_order(entry + 20, little_endian);
        out->link = retk_elf_rd32_order(entry + 24, little_endian);
        out->info = retk_elf_rd32_order(entry + 28, little_endian);
        out->entsize = retk_elf_rd32_order(entry + 36, little_endian);
    }
    return RETK_OK;
}

static retk_status_t retk_elf_rel_string(const uint8_t *table,
                                         uint64_t table_size, uint32_t offset,
                                         const char **out)
{
    const uint8_t *nul;

    if ((uint64_t)offset >= table_size) {
        retk_error_set(RETK_E_FORMAT,
                       "import name offset %u outside string table",
                       (unsigned)offset);
        return RETK_E_FORMAT;
    }
    nul = (const uint8_t *)memchr(table + offset, '\0',
                                  (size_t)(table_size - (uint64_t)offset));
    if (nul == NULL) {
        retk_error_set(RETK_E_FORMAT,
                       "unterminated import name at offset %u",
                       (unsigned)offset);
        return RETK_E_FORMAT;
    }
    *out = (const char *)(table + offset);
    return RETK_OK;
}

static retk_status_t retk_elf_import_push(retk_elf_import_seed_t **seeds,
                                          size_t *count, size_t *capacity,
                                          retk_elf_import_seed_t value)
{
    if (*count == RETK_LOADER_MAX_IMPORTS) {
        retk_error_set(RETK_E_FORMAT, "import count exceeds the %u limit",
                       (unsigned)RETK_LOADER_MAX_IMPORTS);
        return RETK_E_FORMAT;
    }
    if (*count == *capacity) {
        size_t next = *capacity == 0u ? 64u : *capacity * 2u;
        retk_elf_import_seed_t *grown;

        if (next > RETK_LOADER_MAX_IMPORTS || next < *capacity) {
            next = RETK_LOADER_MAX_IMPORTS;
        }
        grown = (retk_elf_import_seed_t *)realloc(*seeds,
                                                 next * sizeof(**seeds));
        if (grown == NULL) {
            retk_error_set(RETK_E_OUT_OF_MEMORY,
                           "import table allocation failed");
            return RETK_E_OUT_OF_MEMORY;
        }
        *seeds = grown;
        *capacity = next;
    }
    (*seeds)[*count] = value;
    (*count)++;
    return RETK_OK;
}

static uint64_t retk_elf_slot_keysort(uint64_t iat_va)
{
    return iat_va == 0u ? UINT64_MAX : iat_va;
}

static int retk_elf_import_seed_compare(const void *left, const void *right)
{
    const retk_elf_import_seed_t *a = (const retk_elf_import_seed_t *)left;
    const retk_elf_import_seed_t *b = (const retk_elf_import_seed_t *)right;
    int name_order = strcmp(a->name, b->name);
    uint64_t a_key = retk_elf_slot_keysort(a->iat_va);
    uint64_t b_key = retk_elf_slot_keysort(b->iat_va);

    if (name_order != 0) {
        return name_order;
    }
    if (a_key < b_key) {
        return -1;
    }
    if (a_key > b_key) {
        return 1;
    }
    return 0;
}

static int retk_elf_jump_slot_type(uint16_t machine)
{
    switch (machine) {
    case RETK_ELF_EM_386:
        return (int)RETK_ELF_R_386_JMP_SLOT;
    case RETK_ELF_EM_X86_64:
        return (int)RETK_ELF_R_X86_64_JUMP_SLOT;
    case RETK_ELF_EM_AARCH64:
        return (int)RETK_ELF_R_AARCH64_JUMP_SLOT;
    default:
        return -1;
    }
}

static uint32_t retk_elf_reloc_symbol_index(uint64_t info, uint8_t elf_class)
{
    if (elf_class == RETK_ELF_CLASS64) {
        return (uint32_t)(info >> 32);
    }
    return (uint32_t)(info >> 8);
}

static uint32_t retk_elf_reloc_type(uint64_t info, uint8_t elf_class)
{
    if (elf_class == RETK_ELF_CLASS64) {
        return (uint32_t)(info & 0xffffffffu);
    }
    return (uint32_t)(info & 0xffu);
}

static void retk_elf_read_symbol_entry(const uint8_t *entry, uint8_t elf_class,
                                       uint8_t little_endian,
                                       uint32_t *name_offset,
                                       uint16_t *section)
{
    *name_offset = retk_elf_rd32_order(entry, little_endian);
    if (elf_class == RETK_ELF_CLASS64) {
        *section = retk_elf_rd16_order(entry + 6, little_endian);
    } else {
        *section = retk_elf_rd16_order(entry + 14, little_endian);
    }
}

/*
 * Collects undefined global/weak symbols referenced by JUMP_SLOT
 * relocations. The GOT slot address (r_offset) becomes `iat_va`; entries
 * without a relocation keep iat_va == 0.
 */
retk_status_t retk_elf_parse_imports(retk_binary_t *binary)
{
    const uint8_t *file;
    size_t file_size;
    retk_elf_ehdr_t header;
    uint16_t section_header_size;
    uint16_t symbol_entry_size;
    retk_elf_import_seed_t *seeds = NULL;
    size_t seed_count = 0;
    size_t seed_capacity = 0;
    retk_import_t *imports = NULL;
    size_t import_count = 0;
    size_t index;
    int jump_slot_type;
    retk_status_t status;

    if (binary == NULL || binary->file == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    file = binary->file;
    file_size = binary->file_size;

    status = retk_elf_read_header(file, file_size, &header);
    if (status != RETK_OK) {
        return status;
    }
    if (header.shnum == 0u) {
        /* No section table means no symbol table and no relocations. */
        return RETK_OK;
    }
    section_header_size = header.elf_class == RETK_ELF_CLASS64
                              ? RETK_ELF_SECTION_HEADER64_SIZE
                              : RETK_ELF_SECTION_HEADER32_SIZE;
    symbol_entry_size = header.elf_class == RETK_ELF_CLASS64
                            ? RETK_ELF_SYMBOL64_SIZE
                            : RETK_ELF_SYMBOL32_SIZE;
    if (header.shentsize != section_header_size) {
        retk_error_set(RETK_E_FORMAT, "unexpected section header size %u",
                       (unsigned)header.shentsize);
        return RETK_E_FORMAT;
    }
    if (header.shnum > RETK_LOADER_MAX_SECTIONS) {
        retk_error_set(RETK_E_FORMAT,
                       "section count %u exceeds the %u section limit",
                       (unsigned)header.shnum,
                       (unsigned)RETK_LOADER_MAX_SECTIONS);
        return RETK_E_FORMAT;
    }
    if (!retk_elf_range_ok(header.shoff,
                           (uint64_t)header.shnum * section_header_size,
                           file_size)) {
        retk_error_set(RETK_E_FORMAT, "section header table outside file");
        return RETK_E_FORMAT;
    }

    jump_slot_type = retk_elf_jump_slot_type(header.machine);

    /* Phase 1: undefined global/weak entries of every dynamic symbol table. */
    for (index = 0; index < header.shnum; index++) {
        const uint8_t *raw = file + header.shoff + index * section_header_size;
        retk_elf_rel_shdr_t shdr;
        const uint8_t *strings;
        uint64_t strings_size;
        uint64_t entries;
        size_t symbol_index;

        retk_elf_rel_header(raw, header.elf_class, header.little_endian,
                            &shdr);
        if (shdr.type != RETK_ELF_SHT_DYNSYM) {
            continue;
        }
        if (shdr.entsize != symbol_entry_size ||
            shdr.size % symbol_entry_size != 0u) {
            retk_error_set(RETK_E_FORMAT,
                           "dynamic symbol table %zu has a bad entry size",
                           index);
            return RETK_E_FORMAT;
        }
        if (shdr.link >= header.shnum) {
            retk_error_set(RETK_E_FORMAT,
                           "dynamic symbol table %zu links outside the table",
                           index);
            return RETK_E_FORMAT;
        }
        {
            const uint8_t *raw_link =
                file + header.shoff + (uint64_t)shdr.link * section_header_size;
            retk_elf_rel_shdr_t link;

            retk_elf_rel_header(raw_link, header.elf_class,
                                header.little_endian, &link);
            if (link.type != RETK_ELF_SHT_STRTAB) {
                retk_error_set(RETK_E_FORMAT,
                               "dynamic symbol table %zu does not link a "
                               "string table",
                               index);
                return RETK_E_FORMAT;
            }
            strings = file + link.offset;
            strings_size = link.size;
        }
        if (!retk_elf_range_ok(shdr.offset, shdr.size, file_size)) {
            retk_error_set(RETK_E_FORMAT,
                           "dynamic symbol table %zu is outside the file",
                           index);
            return RETK_E_FORMAT;
        }

        entries = shdr.size / symbol_entry_size;
        for (symbol_index = 0; symbol_index < (size_t)entries;
             symbol_index++) {
            const uint8_t *entry =
                file + shdr.offset + (uint64_t)symbol_index * symbol_entry_size;
            uint32_t name_offset;
            uint16_t section;
            uint8_t info;
            const char *name;
            retk_elf_import_seed_t seed;

            retk_elf_read_symbol_entry(entry, header.elf_class,
                                       header.little_endian, &name_offset,
                                       &section);
            if (section != RETK_ELF_SHN_UNDEF) {
                continue;
            }
            info = header.elf_class == RETK_ELF_CLASS64 ? entry[4] : entry[12];
            if ((info >> 4) == 0u) { /* STB_LOCAL cannot be an import */
                continue;
            }
            status = retk_elf_rel_string(strings, strings_size, name_offset,
                                         &name);
            if (status != RETK_OK) {
                goto fail;
            }
            if (name[0] == '\0') {
                continue;
            }
            seed.name = name;
            seed.iat_va = 0;
            status = retk_elf_import_push(&seeds, &seed_count, &seed_capacity,
                                          seed);
            if (status != RETK_OK) {
                goto fail;
            }
        }
    }

    /* Phase 2: JUMP_SLOT relocations contribute the GOT slot addresses. */
    if (jump_slot_type >= 0) {
        for (index = 0; index < header.shnum; index++) {
            const uint8_t *raw =
                file + header.shoff + index * section_header_size;
            retk_elf_rel_shdr_t shdr;
            retk_elf_rel_shdr_t symtab;
            uint64_t expected_entry;
            uint64_t entries;
            uint64_t symbol_entries;
            const uint8_t *sym_raw;
            const uint8_t *strings;
            uint64_t strings_size;
            size_t reloc_index;

            retk_elf_rel_header(raw, header.elf_class, header.little_endian,
                                &shdr);
            if (shdr.type != RETK_ELF_SHT_RELA && shdr.type != RETK_ELF_SHT_REL) {
                continue;
            }
            if (header.elf_class == RETK_ELF_CLASS64) {
                expected_entry = shdr.type == RETK_ELF_SHT_RELA
                                     ? RETK_ELF_R_RELA64_SIZE
                                     : RETK_ELF_R_REL64_SIZE;
            } else {
                expected_entry = shdr.type == RETK_ELF_SHT_RELA
                                     ? RETK_ELF_R_RELA32_SIZE
                                     : RETK_ELF_R_REL32_SIZE;
            }
            if (shdr.entsize != expected_entry ||
                shdr.size % expected_entry != 0u) {
                retk_error_set(RETK_E_FORMAT,
                               "relocation table %zu has a bad entry size",
                               index);
                return RETK_E_FORMAT;
            }
            if (shdr.link >= header.shnum) {
                retk_error_set(RETK_E_FORMAT,
                               "relocation table %zu links outside the table",
                               index);
                return RETK_E_FORMAT;
            }
            if (!retk_elf_range_ok(shdr.offset, shdr.size, file_size)) {
                retk_error_set(RETK_E_FORMAT,
                               "relocation table %zu is outside the file",
                               index);
                return RETK_E_FORMAT;
            }

            sym_raw = file + header.shoff +
                      (uint64_t)shdr.link * section_header_size;
            retk_elf_rel_header(sym_raw, header.elf_class,
                                header.little_endian, &symtab);
            if (symtab.type != RETK_ELF_SHT_DYNSYM &&
                symtab.type != RETK_ELF_SHT_SYMTAB) {
                retk_error_set(RETK_E_FORMAT,
                               "relocation table %zu does not link a symbol "
                               "table",
                               index);
                return RETK_E_FORMAT;
            }
            if (symtab.entsize != symbol_entry_size ||
                symtab.size % symbol_entry_size != 0u) {
                retk_error_set(RETK_E_FORMAT,
                               "relocated symbol table has a bad entry size");
                return RETK_E_FORMAT;
            }
            {
                const uint8_t *raw_link =
                    file + header.shoff +
                    (uint64_t)symtab.link * section_header_size;
                retk_elf_rel_shdr_t link;

                retk_elf_rel_header(raw_link, header.elf_class,
                                    header.little_endian, &link);
                if (link.type != RETK_ELF_SHT_STRTAB) {
                    retk_error_set(RETK_E_FORMAT,
                                   "relocated symbol table does not link a "
                                   "string table");
                    return RETK_E_FORMAT;
                }
                strings = file + link.offset;
                strings_size = link.size;
            }
            if (!retk_elf_range_ok(symtab.offset, symtab.size, file_size)) {
                retk_error_set(RETK_E_FORMAT,
                               "relocated symbol table is outside the file");
                return RETK_E_FORMAT;
            }

            symbol_entries = symtab.size / symbol_entry_size;
            entries = shdr.size / expected_entry;
            for (reloc_index = 0; reloc_index < (size_t)entries;
                 reloc_index++) {
                const uint8_t *entry =
                    file + shdr.offset +
                    (uint64_t)reloc_index * expected_entry;
                uint64_t offset;
                uint64_t info;
                uint32_t symbol_index;
                uint32_t type;
                const uint8_t *symbol;
                uint32_t name_offset;
                uint16_t section;
                const char *name;
                retk_elf_import_seed_t seed;

                if (header.elf_class == RETK_ELF_CLASS64) {
                    offset =
                        retk_elf_rd64_order(entry, header.little_endian);
                    info = retk_elf_rd64_order(entry + 8,
                                               header.little_endian);
                } else {
                    offset =
                        retk_elf_rd32_order(entry, header.little_endian);
                    info = retk_elf_rd32_order(entry + 4,
                                               header.little_endian);
                }
                type = retk_elf_reloc_type(info, header.elf_class);
                if (type != (uint32_t)jump_slot_type) {
                    continue;
                }
                symbol_index =
                    retk_elf_reloc_symbol_index(info, header.elf_class);
                if ((uint64_t)symbol_index >= symbol_entries) {
                    retk_error_set(RETK_E_FORMAT,
                                   "relocation symbol index %u outside the "
                                   "symbol table",
                                   (unsigned)symbol_index);
                    return RETK_E_FORMAT;
                }
                symbol = file + symtab.offset +
                         (uint64_t)symbol_index * symbol_entry_size;
                retk_elf_read_symbol_entry(symbol, header.elf_class,
                                           header.little_endian, &name_offset,
                                           &section);
                if (section != RETK_ELF_SHN_UNDEF) {
                    continue;
                }
                status = retk_elf_rel_string(strings, strings_size,
                                             name_offset, &name);
                if (status != RETK_OK) {
                    return status;
                }
                if (name[0] == '\0') {
                    continue;
                }
                seed.name = name;
                seed.iat_va = offset;
                status = retk_elf_import_push(&seeds, &seed_count,
                                              &seed_capacity, seed);
                if (status != RETK_OK) {
                    return status;
                }
            }
        }
    }

    if (seed_count == 0u) {
        free(seeds);
        return RETK_OK;
    }

    qsort(seeds, seed_count, sizeof(*seeds), retk_elf_import_seed_compare);

    imports = (retk_import_t *)calloc(seed_count, sizeof(*imports));
    if (imports == NULL) {
        free(seeds);
        retk_error_set(RETK_E_OUT_OF_MEMORY, "import view allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }

    /* Sorted by name with real slots first: keep the first entry per name. */
    for (index = 0; index < seed_count; index++) {
        if (import_count > 0u &&
            strcmp(imports[import_count - 1u].name, seeds[index].name) == 0) {
            continue;
        }
        imports[import_count].module = NULL;
        imports[import_count].name = seeds[index].name;
        imports[import_count].iat_va = seeds[index].iat_va;
        imports[import_count].ordinal = 0;
        imports[import_count].by_ordinal = 0;
        import_count++;
    }

    free(seeds);
    binary->imports = imports;
    binary->import_count = import_count;
    return RETK_OK;

fail:
    free(seeds);
    return status;
}
