/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "loader/elf_internal.h"
#include "loader/internal.h"

typedef struct {
    uint32_t name_offset;
    uint32_t type;
    uint64_t flags;
    uint64_t addr;
    uint64_t offset;
    uint64_t size;
    uint32_t link;
    uint32_t info;
    uint64_t align;
    uint64_t entsize;
} retk_elf_shdr_t;

static retk_status_t retk_elf_string(const uint8_t *table, uint64_t table_size,
                                     uint32_t offset, const char **out)
{
    const uint8_t *nul;

    if ((uint64_t)offset >= table_size) {
        retk_error_set(RETK_E_FORMAT,
                       "string offset %u outside string table",
                       (unsigned)offset);
        return RETK_E_FORMAT;
    }
    nul = (const uint8_t *)memchr(table + offset, '\0',
                                  (size_t)(table_size - (uint64_t)offset));
    if (nul == NULL) {
        retk_error_set(RETK_E_FORMAT, "unterminated string at offset %u",
                       (unsigned)offset);
        return RETK_E_FORMAT;
    }
    *out = (const char *)(table + offset);
    return RETK_OK;
}

static void retk_elf_read_section_header(const uint8_t *p, uint8_t elf_class,
                                         uint8_t little_endian,
                                         retk_elf_shdr_t *out)
{
    out->name_offset = retk_elf_rd32_order(p, little_endian);
    out->type = retk_elf_rd32_order(p + 4, little_endian);

    if (elf_class == RETK_ELF_CLASS64) {
        out->flags = retk_elf_rd64_order(p + 8, little_endian);
        out->addr = retk_elf_rd64_order(p + 16, little_endian);
        out->offset = retk_elf_rd64_order(p + 24, little_endian);
        out->size = retk_elf_rd64_order(p + 32, little_endian);
        out->link = retk_elf_rd32_order(p + 40, little_endian);
        out->info = retk_elf_rd32_order(p + 44, little_endian);
        out->align = retk_elf_rd64_order(p + 48, little_endian);
        out->entsize = retk_elf_rd64_order(p + 56, little_endian);
    } else {
        out->flags = retk_elf_rd32_order(p + 8, little_endian);
        out->addr = retk_elf_rd32_order(p + 12, little_endian);
        out->offset = retk_elf_rd32_order(p + 16, little_endian);
        out->size = retk_elf_rd32_order(p + 20, little_endian);
        out->link = retk_elf_rd32_order(p + 24, little_endian);
        out->info = retk_elf_rd32_order(p + 28, little_endian);
        out->align = retk_elf_rd32_order(p + 32, little_endian);
        out->entsize = retk_elf_rd32_order(p + 36, little_endian);
    }
}

static retk_symbol_kind_t retk_elf_symbol_kind(uint8_t type)
{
    switch (type) {
    case RETK_ELF_STT_FUNC:
    case RETK_ELF_STT_GNU_IFUNC:
        return RETK_SYMBOL_FUNCTION;
    case RETK_ELF_STT_OBJECT:
        return RETK_SYMBOL_OBJECT;
    default:
        return RETK_SYMBOL_NOTYPE;
    }
}

static int retk_elf_binding_rank(uint8_t binding)
{
    if (binding == 1u) { /* STB_GLOBAL */
        return 2;
    }
    if (binding == 2u) { /* STB_WEAK */
        return 1;
    }
    return 0;
}

static int retk_elf_symbol_compare(const void *left, const void *right)
{
    const retk_symbol_t *a = (const retk_symbol_t *)left;
    const retk_symbol_t *b = (const retk_symbol_t *)right;

    if (a->va < b->va) {
        return -1;
    }
    if (a->va > b->va) {
        return 1;
    }
    return strcmp(a->name, b->name);
}

static void retk_elf_sections_release(retk_section_t *sections,
                                      retk_symbol_t *symbols)
{
    free(sections);
    free(symbols);
}

retk_status_t retk_elf_parse_sections(retk_binary_t *binary)
{
    const uint8_t *file;
    size_t file_size;
    retk_elf_ehdr_t header;
    uint16_t section_header_size;
    uint16_t symbol_entry_size;
    retk_elf_shdr_t *headers = NULL;
    const uint8_t *shstrtab = NULL;
    uint64_t shstrtab_size = 0;
    retk_section_t *sections = NULL;
    retk_symbol_t *symbols = NULL;
    size_t symbol_count = 0;
    size_t symbol_capacity = 0;
    size_t index;
    size_t entry_index;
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

    section_header_size = header.elf_class == RETK_ELF_CLASS64
                              ? RETK_ELF_SECTION_HEADER64_SIZE
                              : RETK_ELF_SECTION_HEADER32_SIZE;
    symbol_entry_size = header.elf_class == RETK_ELF_CLASS64
                            ? RETK_ELF_SYMBOL64_SIZE
                            : RETK_ELF_SYMBOL32_SIZE;

    if (header.shnum == 0u) {
        if (header.shoff == 0u) {
            /* Stripped image: no section table is legal and nothing to name. */
            return RETK_OK;
        }
        retk_error_set(RETK_E_UNSUPPORTED,
                       "extended ELF section numbering is not supported");
        return RETK_E_UNSUPPORTED;
    }
    if (header.shoff == 0u) {
        retk_error_set(RETK_E_FORMAT,
                       "section count without a section header table");
        return RETK_E_FORMAT;
    }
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

    headers = (retk_elf_shdr_t *)calloc(header.shnum, sizeof(*headers));
    if (headers == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "section table allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }

    for (index = 0; index < header.shnum; index++) {
        const uint8_t *entry =
            file + header.shoff + index * section_header_size;

        retk_elf_read_section_header(entry, header.elf_class,
                                     header.little_endian, &headers[index]);

        if (headers[index].type == RETK_ELF_SHT_NOBITS) {
            continue;
        }
        if (!retk_elf_range_ok(headers[index].offset, headers[index].size,
                               file_size)) {
            retk_error_set(RETK_E_FORMAT,
                           "section %zu file range outside image", index);
            free(headers);
            return RETK_E_FORMAT;
        }
    }

    if (header.shstrndx == RETK_ELF_SHN_XINDEX) {
        retk_error_set(RETK_E_UNSUPPORTED,
                       "extended section name index is not supported");
        free(headers);
        return RETK_E_UNSUPPORTED;
    }
    if (header.shstrndx != RETK_ELF_SHT_NULL_INDEX) {
        if (header.shstrndx >= header.shnum) {
            retk_error_set(RETK_E_FORMAT,
                           "section name table index outside table");
            free(headers);
            return RETK_E_FORMAT;
        }
        if (headers[header.shstrndx].type != RETK_ELF_SHT_STRTAB) {
            retk_error_set(RETK_E_FORMAT,
                           "section name table is not a string table");
            free(headers);
            return RETK_E_FORMAT;
        }
        shstrtab = file + headers[header.shstrndx].offset;
        shstrtab_size = headers[header.shstrndx].size;
    }

    sections = (retk_section_t *)calloc(header.shnum, sizeof(*sections));
    if (sections == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "section view allocation failed");
        free(headers);
        return RETK_E_OUT_OF_MEMORY;
    }

    for (index = 0; index < header.shnum; index++) {
        const char *name = "";

        if (shstrtab != NULL) {
            status = retk_elf_string(shstrtab, shstrtab_size,
                                     headers[index].name_offset, &name);
            if (status != RETK_OK) {
                goto fail;
            }
        }
        sections[index].name = name;
        sections[index].va = headers[index].addr;
        sections[index].offset = headers[index].offset;
        sections[index].size = headers[index].size;
        sections[index].type = headers[index].type;
        sections[index].flags = headers[index].flags;
    }

    /* Validate every symbol table described by the section headers. */
    for (index = 0; index < header.shnum; index++) {
        const retk_elf_shdr_t *symtab = &headers[index];

        if (symtab->type != RETK_ELF_SHT_SYMTAB &&
            symtab->type != RETK_ELF_SHT_DYNSYM) {
            continue;
        }
        if (symtab->entsize != symbol_entry_size) {
            retk_error_set(RETK_E_FORMAT,
                           "symbol table %zu has entry size %llu, expected %u",
                           index, (unsigned long long)symtab->entsize,
                           (unsigned)symbol_entry_size);
            status = RETK_E_FORMAT;
            goto fail;
        }
        if (symtab->size % symbol_entry_size != 0u) {
            retk_error_set(RETK_E_FORMAT,
                           "symbol table %zu size is not a multiple of %u",
                           index, (unsigned)symbol_entry_size);
            status = RETK_E_FORMAT;
            goto fail;
        }
        if (symtab->link >= header.shnum) {
            retk_error_set(RETK_E_FORMAT,
                           "symbol table %zu links outside the section table",
                           index);
            status = RETK_E_FORMAT;
            goto fail;
        }
        if (headers[symtab->link].type != RETK_ELF_SHT_STRTAB) {
            retk_error_set(RETK_E_FORMAT,
                           "symbol table %zu does not link a string table",
                           index);
            status = RETK_E_FORMAT;
            goto fail;
        }

        {
            uint64_t entries = symtab->size / symbol_entry_size;

            if (entries > RETK_LOADER_MAX_SYMBOLS - symbol_capacity) {
                retk_error_set(RETK_E_FORMAT,
                               "symbol count exceeds the %u symbol limit",
                               (unsigned)RETK_LOADER_MAX_SYMBOLS);
                status = RETK_E_FORMAT;
                goto fail;
            }
            symbol_capacity += (size_t)entries;
        }
    }

    if (symbol_capacity > 0u) {
        symbols = (retk_symbol_t *)calloc(symbol_capacity, sizeof(*symbols));
        if (symbols == NULL) {
            retk_error_set(RETK_E_OUT_OF_MEMORY,
                           "symbol table allocation failed");
            status = RETK_E_OUT_OF_MEMORY;
            goto fail;
        }
    }

    for (index = 0; index < header.shnum; index++) {
        const retk_elf_shdr_t *symtab = &headers[index];
        const uint8_t *strings;
        uint64_t strings_size;
        uint64_t entries;
        size_t symbol_index;

        if (symtab->type != RETK_ELF_SHT_SYMTAB &&
            symtab->type != RETK_ELF_SHT_DYNSYM) {
            continue;
        }

        strings = file + headers[symtab->link].offset;
        strings_size = headers[symtab->link].size;
        entries = symtab->size / symbol_entry_size;

        for (symbol_index = 0; symbol_index < (size_t)entries;
             symbol_index++) {
            const uint8_t *entry =
                file + symtab->offset +
                (uint64_t)symbol_index * symbol_entry_size;
            uint32_t name_offset =
                retk_elf_rd32_order(entry, header.little_endian);
            uint8_t info;
            uint16_t section;
            uint64_t value;
            uint64_t symbol_size;
            const char *name;

            if (header.elf_class == RETK_ELF_CLASS64) {
                info = entry[4];
                section =
                    retk_elf_rd16_order(entry + 6, header.little_endian);
                value = retk_elf_rd64_order(entry + 8, header.little_endian);
                symbol_size =
                    retk_elf_rd64_order(entry + 16, header.little_endian);
            } else {
                value = retk_elf_rd32_order(entry + 4,
                                            header.little_endian);
                symbol_size = retk_elf_rd32_order(entry + 8,
                                                  header.little_endian);
                info = entry[12];
                section =
                    retk_elf_rd16_order(entry + 14, header.little_endian);
            }

            status = retk_elf_string(strings, strings_size, name_offset, &name);
            if (status != RETK_OK) {
                goto fail;
            }
            if (name[0] == '\0' || section == RETK_ELF_SHN_UNDEF) {
                continue;
            }

            symbols[symbol_count].name = name;
            symbols[symbol_count].va = value;
            symbols[symbol_count].size = symbol_size;
            symbols[symbol_count].kind =
                retk_elf_symbol_kind((uint8_t)(info & 0xfu));
            symbols[symbol_count].section_index = section;
            symbols[symbol_count].binding = (uint8_t)(info >> 4);
            symbol_count++;
        }
    }

    if (symbol_count > 1u) {
        qsort(symbols, symbol_count, sizeof(*symbols),
              retk_elf_symbol_compare);
    }

    /* Collapse .symtab/.dynsym duplicates: same address and name. */
    if (symbol_count > 1u) {
        size_t write = 0;

        for (entry_index = 0; entry_index < symbol_count; entry_index++) {
            retk_symbol_t *incoming = &symbols[entry_index];

            if (write > 0u && symbols[write - 1u].va == incoming->va &&
                strcmp(symbols[write - 1u].name, incoming->name) == 0) {
                retk_symbol_t *kept = &symbols[write - 1u];

                if (retk_elf_binding_rank(incoming->binding) >
                    retk_elf_binding_rank(kept->binding)) {
                    kept->binding = incoming->binding;
                }
                if (incoming->size > kept->size) {
                    kept->size = incoming->size;
                }
                continue;
            }
            symbols[write] = *incoming;
            write++;
        }
        symbol_count = write;
    }

    free(headers);
    binary->sections = sections;
    binary->section_count = header.shnum;
    binary->symbols = symbols;
    binary->symbol_count = symbol_count;
    return RETK_OK;

fail:
    free(headers);
    retk_elf_sections_release(sections, symbols);
    return status;
}
