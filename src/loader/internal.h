/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_LOADER_INTERNAL_H
#define RETK_LOADER_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "core/internal.h"

#define RETK_LOADER_MAX_SEGMENTS 1024u
#define RETK_LOADER_MAX_SECTIONS 4096u
#define RETK_LOADER_MAX_SYMBOLS 262144u
#define RETK_LOADER_MAX_STRINGS 2097152u
#define RETK_LOADER_MAX_IMPORTS 65536u
#define RETK_LOADER_ELF_PF_X UINT32_C(0x1)
#define RETK_LOADER_PE_SCN_MEM_EXECUTE UINT32_C(0x20000000)

typedef struct {
    uint64_t vaddr;
    uint64_t offset;
    uint64_t filesz;
    uint64_t memsz;
    uint32_t flags;
} retk_segment_t;

typedef struct {
    retk_string_t *strings;
    size_t string_count;
    retk_mutex_t mutex;
    int mutex_initialized;
    int loaded;
} retk_string_cache_t;

struct retk_binary {
    char           *path;
    const uint8_t  *file;
    size_t          file_size;
    /* 1 when `file` is a mapping this handle owns and must unmap on close;
     * 0 when `file` is borrowed (retk_binary_open_memory) and the caller
     * owns the bytes. */
    uint8_t         file_mapped;
    retk_format_t   format;
    retk_arch_t     arch;
    uint8_t         little_endian;
    uint64_t        entry;
    uint64_t        image_base;

    retk_segment_t *segments;
    size_t          segment_count;

    retk_section_t *sections;
    size_t          section_count;
    char           *section_name_pool;

    retk_symbol_t  *symbols;
    size_t          symbol_count;

    retk_import_t  *imports;
    size_t          import_count;

    retk_string_cache_t *string_cache;
};

/*
 * SHA-256 (FIPS 180-4) over an arbitrary buffer. Used by the loader for file
 * identity (ADR-0005 D-5) and by tests for the primitive itself.
 */
void retk_sha256_buffer(const uint8_t *data, size_t length, uint8_t digest[32]);

retk_status_t retk_loader_map_file(const char *path, const uint8_t **out,
                                    size_t *out_size);
void retk_loader_unmap_file(const uint8_t *data, size_t size);
retk_status_t retk_loader_ensure_strings(const retk_binary_t *binary);

/* Parses an ELF image in place and fills format/arch/entry/segments. */
retk_status_t retk_elf_parse(retk_binary_t *binary);

/*
 * Parses the section header table, section names, and named defined symbols
 * from SHT_SYMTAB/SHT_DYNSYM. A stripped image without a section table is
 * valid and yields zero sections and zero symbols.
 */
retk_status_t retk_elf_parse_sections(retk_binary_t *binary);

/*
 * Parses PE32/PE32+ image: COFF header, optional header, sections, entry
 * point, export directory (as symbols) and import directory.
 */
retk_status_t retk_pe_parse(retk_binary_t *binary);

/*
 * Collects ELF imports: undefined global/weak entries of SHT_DYNSYM plus the
 * GOT slot addresses carried by JUMP_SLOT relocations. Import names are sorted
 * and deduplicated; `module` stays NULL (ELF does not bind imports to a
 * library at relocation level without versioning data).
 */
retk_status_t retk_elf_parse_imports(retk_binary_t *binary);

/*
 * Extracts printable ASCII runs (at least four bytes, at most 1024 bytes per
 * entry) from file-backed non-executable segments. Runs longer than the
 * per-string cap are reported truncated. Emitted in ascending file offset
 * order; overlapping segments are scanned only once.
 */
retk_status_t retk_loader_extract_strings(const retk_binary_t *binary);

#endif /* RETK_LOADER_INTERNAL_H */
