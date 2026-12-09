/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_LOADER_INTERNAL_H
#define RETK_LOADER_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "core/internal.h"

#define RETK_LOADER_MAX_FILE_SIZE (512u * 1024u * 1024u)
#define RETK_LOADER_MAX_SEGMENTS 1024u
#define RETK_LOADER_MAX_SECTIONS 4096u
#define RETK_LOADER_MAX_SYMBOLS 262144u
#define RETK_LOADER_MAX_STRINGS 262144u
#define RETK_LOADER_MAX_IMPORTS 65536u

typedef struct {
    uint64_t vaddr;
    uint64_t offset;
    uint64_t filesz;
    uint64_t memsz;
    uint32_t flags;
} retk_segment_t;

struct retk_binary {
    char           *path;
    uint8_t        *file;
    size_t          file_size;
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

    retk_string_t  *strings;
    size_t          string_count;

    uint8_t         sha256[32];
};

/*
 * SHA-256 (FIPS 180-4) over an arbitrary buffer. Used by the loader for file
 * identity (ADR-0005 D-5) and by tests for the primitive itself.
 */
void retk_sha256_buffer(const uint8_t *data, size_t length, uint8_t digest[32]);

/* Reads the whole file into a private heap buffer. Read-only, bounded. */
retk_status_t retk_loader_read_file(const char *path, uint8_t **out,
                                    size_t *out_size);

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
 * entry) from the file-backed bytes of every segment. Runs that longer than
 * the per-string cap are reported truncated. Emitted in ascending file offset
 * order; overlapping segments are scanned only once.
 */
retk_status_t retk_loader_extract_strings(retk_binary_t *binary);

#endif /* RETK_LOADER_INTERNAL_H */
