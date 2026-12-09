/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "loader/internal.h"

#define RETK_PE_DOS_HEADER_SIZE 64u
#define RETK_PE_COFF_HEADER_SIZE 20u
#define RETK_PE_SECTION_HEADER_SIZE 40u
#define RETK_PE_IMPORT_DESCRIPTOR_SIZE 20u
#define RETK_PE_MAX_SECTIONS 96u
#define RETK_PE_MAX_EXPORTS 65536u
#define RETK_PE_MAX_IMPORT_DESCRIPTORS 4096u
#define RETK_PE_MAX_THUNKS 65536u
#define RETK_PE_MAX_IMPORTS 65536u
#define RETK_PE_MAX_STRING 4096u

#define RETK_PE_MACHINE_I386 0x014cu
#define RETK_PE_MACHINE_AMD64 0x8664u
#define RETK_PE_MACHINE_ARM64 0xaa64u

#define RETK_PE_MAGIC32 0x010bu
#define RETK_PE_MAGIC64 0x020bu

static uint16_t retk_pe_rd16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t retk_pe_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t retk_pe_rd64(const uint8_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static int retk_pe_range_ok(uint64_t offset, uint64_t length, size_t size)
{
    return offset <= (uint64_t)size && length <= (uint64_t)size - offset;
}

static retk_status_t retk_pe_map(const retk_binary_t *binary, uint32_t rva,
                                 uint64_t length, const uint8_t **out)
{
    uint64_t va;
    size_t index;

    if (length > (uint64_t)binary->file_size) {
        retk_error_set(RETK_E_FORMAT, "RVA range length is absurd");
        return RETK_E_FORMAT;
    }
    if ((uint64_t)rva > UINT64_MAX - binary->image_base) {
        retk_error_set(RETK_E_FORMAT, "RVA addition overflows");
        return RETK_E_FORMAT;
    }
    va = binary->image_base + rva;

    for (index = 0; index < binary->segment_count; index++) {
        const retk_segment_t *segment = &binary->segments[index];
        uint64_t delta;

        if (va < segment->vaddr) {
            continue;
        }
        delta = va - segment->vaddr;
        if (delta <= segment->filesz && length <= segment->filesz - delta) {
            *out = binary->file + segment->offset + delta;
            return RETK_OK;
        }
    }

    retk_error_set_address(RETK_E_NOT_FOUND, va,
                           "RVA is not backed by file data");
    return RETK_E_NOT_FOUND;
}

static retk_status_t retk_pe_cstring(const retk_binary_t *binary, uint32_t rva,
                                     const char **out)
{
    uint64_t va;
    size_t index;

    if ((uint64_t)rva > UINT64_MAX - binary->image_base) {
        retk_error_set(RETK_E_FORMAT, "RVA addition overflows");
        return RETK_E_FORMAT;
    }
    va = binary->image_base + rva;

    for (index = 0; index < binary->segment_count; index++) {
        const retk_segment_t *segment = &binary->segments[index];
        uint64_t delta;
        const uint8_t *start;
        const uint8_t *nul;
        size_t available;

        if (va < segment->vaddr) {
            continue;
        }
        delta = va - segment->vaddr;
        if (delta >= segment->filesz) {
            continue;
        }
        start = binary->file + segment->offset + delta;
        available = (size_t)(segment->filesz - delta);
        nul = (const uint8_t *)memchr(start, '\0', available);
        if (nul == NULL) {
            retk_error_set(RETK_E_FORMAT, "unterminated string in PE image");
            return RETK_E_FORMAT;
        }
        if ((size_t)(nul - start) > RETK_PE_MAX_STRING) {
            retk_error_set(RETK_E_FORMAT, "PE string exceeds the length limit");
            return RETK_E_FORMAT;
        }
        *out = (const char *)start;
        return RETK_OK;
    }

    retk_error_set_address(RETK_E_NOT_FOUND, va,
                           "string RVA is not file-backed");
    return RETK_E_NOT_FOUND;
}

static uint16_t retk_pe_section_for_rva(const retk_binary_t *binary,
                                        uint32_t rva)
{
    size_t index;

    for (index = 0; index < binary->segment_count; index++) {
        const retk_segment_t *segment = &binary->segments[index];
        uint64_t section_rva = segment->vaddr - binary->image_base;

        if ((uint64_t)rva >= section_rva &&
            (uint64_t)rva < section_rva + segment->memsz) {
            return (uint16_t)(index + 1u);
        }
    }
    return 0u;
}

static int retk_pe_symbol_compare(const void *left, const void *right)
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

static retk_status_t retk_pe_parse_exports(retk_binary_t *binary,
                                           uint32_t directory_rva,
                                           uint32_t directory_size)
{
    const uint8_t *directory;
    const uint8_t *functions;
    const uint8_t *names;
    const uint8_t *ordinals;
    uint32_t function_count;
    uint32_t name_count;
    uint32_t functions_rva;
    uint32_t names_rva;
    uint32_t ordinals_rva;
    retk_symbol_t *symbols;
    size_t symbol_count = 0;
    uint32_t index;
    retk_status_t status;

    if (directory_size == 0u) {
        return RETK_OK;
    }

    status = retk_pe_map(binary, directory_rva, 40u, &directory);
    if (status != RETK_OK) {
        return status;
    }

    function_count = retk_pe_rd32(directory + 20);
    name_count = retk_pe_rd32(directory + 24);
    if (function_count > RETK_PE_MAX_EXPORTS ||
        name_count > RETK_PE_MAX_EXPORTS) {
        retk_error_set(RETK_E_FORMAT, "PE export count exceeds the limit");
        return RETK_E_FORMAT;
    }
    if (name_count == 0u) {
        return RETK_OK;
    }
    if (function_count == 0u) {
        retk_error_set(RETK_E_FORMAT,
                       "PE export names exist without address entries");
        return RETK_E_FORMAT;
    }

    functions_rva = retk_pe_rd32(directory + 28);
    names_rva = retk_pe_rd32(directory + 32);
    ordinals_rva = retk_pe_rd32(directory + 36);

    status = retk_pe_map(binary, functions_rva,
                         (uint64_t)function_count * 4u, &functions);
    if (status != RETK_OK) {
        return status;
    }
    status = retk_pe_map(binary, names_rva, (uint64_t)name_count * 4u, &names);
    if (status != RETK_OK) {
        return status;
    }
    status = retk_pe_map(binary, ordinals_rva, (uint64_t)name_count * 2u,
                         &ordinals);
    if (status != RETK_OK) {
        return status;
    }

    symbols = (retk_symbol_t *)calloc(name_count, sizeof(*symbols));
    if (symbols == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "export table allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }

    for (index = 0; index < name_count; index++) {
        uint32_t name_rva = retk_pe_rd32(names + (uint64_t)index * 4u);
        uint16_t ordinal = retk_pe_rd16(ordinals + (uint64_t)index * 2u);
        uint32_t function_rva;
        const char *name;
        uint64_t va;

        if (ordinal >= function_count) {
            retk_error_set(RETK_E_FORMAT,
                           "export ordinal %u exceeds the function table",
                           (unsigned)ordinal);
            free(symbols);
            return RETK_E_FORMAT;
        }
        function_rva = retk_pe_rd32(functions + (uint64_t)ordinal * 4u);
        if (function_rva == 0u) {
            continue;
        }
        /* Forwarded exports point inside the export directory itself. */
        if (function_rva >= directory_rva &&
            function_rva - directory_rva < directory_size) {
            continue;
        }

        status = retk_pe_cstring(binary, name_rva, &name);
        if (status != RETK_OK) {
            free(symbols);
            return status;
        }
        if ((uint64_t)function_rva > UINT64_MAX - binary->image_base) {
            retk_error_set(RETK_E_FORMAT, "export address overflows");
            free(symbols);
            return RETK_E_FORMAT;
        }
        va = binary->image_base + function_rva;

        symbols[symbol_count].name = name;
        symbols[symbol_count].va = va;
        symbols[symbol_count].size = 0;
        symbols[symbol_count].kind = RETK_SYMBOL_NOTYPE;
        symbols[symbol_count].section_index =
            retk_pe_section_for_rva(binary, function_rva);
        symbols[symbol_count].binding = 1; /* exported = global */
        symbol_count++;
    }

    if (symbol_count > 1u) {
        qsort(symbols, symbol_count, sizeof(*symbols),
              retk_pe_symbol_compare);
    }
    if (symbol_count == 0u) {
        free(symbols);
        return RETK_OK;
    }

    binary->symbols = symbols;
    binary->symbol_count = symbol_count;
    return RETK_OK;
}

static retk_status_t retk_pe_push_import(retk_import_t **imports,
                                         size_t *count, size_t *capacity,
                                         retk_import_t value)
{
    if (*count == RETK_PE_MAX_IMPORTS) {
        retk_error_set(RETK_E_FORMAT, "PE import count exceeds the limit");
        return RETK_E_FORMAT;
    }
    if (*count == *capacity) {
        size_t next = *capacity == 0u ? 64u : *capacity * 2u;
        retk_import_t *grown;

        if (next > RETK_PE_MAX_IMPORTS || next < *capacity) {
            next = RETK_PE_MAX_IMPORTS;
        }
        grown = (retk_import_t *)realloc(*imports, next * sizeof(**imports));
        if (grown == NULL) {
            retk_error_set(RETK_E_OUT_OF_MEMORY,
                           "import table allocation failed");
            return RETK_E_OUT_OF_MEMORY;
        }
        *imports = grown;
        *capacity = next;
    }
    (*imports)[*count] = value;
    (*count)++;
    return RETK_OK;
}

static retk_status_t retk_pe_parse_imports(retk_binary_t *binary,
                                           uint32_t directory_rva,
                                           uint32_t directory_size)
{
    const uint8_t *directory;
    uint32_t descriptor_count;
    retk_import_t *imports = NULL;
    size_t import_count = 0;
    size_t import_capacity = 0;
    size_t entry_size = binary->arch == RETK_ARCH_X86 ? 4u : 8u;
    uint64_t high_bit = entry_size == 8u ? (1ull << 63) : (1ull << 31);
    uint32_t descriptor_index;
    int terminated = 0;
    retk_status_t status;

    if (directory_size == 0u) {
        return RETK_OK;
    }
    if (directory_size < RETK_PE_IMPORT_DESCRIPTOR_SIZE) {
        retk_error_set(RETK_E_FORMAT, "PE import directory is truncated");
        return RETK_E_FORMAT;
    }

    descriptor_count = directory_size / RETK_PE_IMPORT_DESCRIPTOR_SIZE;
    if (descriptor_count > RETK_PE_MAX_IMPORT_DESCRIPTORS) {
        descriptor_count = RETK_PE_MAX_IMPORT_DESCRIPTORS;
    }
    status = retk_pe_map(
        binary, directory_rva,
        (uint64_t)descriptor_count * RETK_PE_IMPORT_DESCRIPTOR_SIZE,
        &directory);
    if (status != RETK_OK) {
        return status;
    }

    for (descriptor_index = 0; descriptor_index < descriptor_count;
         descriptor_index++) {
        const uint8_t *descriptor =
            directory +
            (uint64_t)descriptor_index * RETK_PE_IMPORT_DESCRIPTOR_SIZE;
        uint32_t original_thunk_rva = retk_pe_rd32(descriptor);
        uint32_t name_rva = retk_pe_rd32(descriptor + 12);
        uint32_t first_thunk_rva = retk_pe_rd32(descriptor + 16);
        uint32_t thunk_rva;
        const char *module;
        uint32_t thunk_index;

        if (retk_pe_rd32(descriptor) == 0u &&
            retk_pe_rd32(descriptor + 4) == 0u &&
            retk_pe_rd32(descriptor + 8) == 0u &&
            retk_pe_rd32(descriptor + 12) == 0u &&
            retk_pe_rd32(descriptor + 16) == 0u) {
            terminated = 1;
            break;
        }
        if (first_thunk_rva == 0u) {
            retk_error_set(RETK_E_FORMAT,
                           "PE import descriptor has no IAT address");
            free(imports);
            return RETK_E_FORMAT;
        }
        status = retk_pe_cstring(binary, name_rva, &module);
        if (status != RETK_OK) {
            free(imports);
            return status;
        }
        thunk_rva = original_thunk_rva != 0u ? original_thunk_rva
                                             : first_thunk_rva;

        for (thunk_index = 0; thunk_index < RETK_PE_MAX_THUNKS;
             thunk_index++) {
            uint64_t thunk_offset = (uint64_t)thunk_index * entry_size;
            uint64_t thunk_address = (uint64_t)thunk_rva + thunk_offset;
            const uint8_t *slot;
            uint64_t value;
            retk_import_t item;
            uint64_t iat_va;

            if (thunk_address > UINT32_MAX) {
                retk_error_set(RETK_E_FORMAT, "import thunk RVA overflows");
                free(imports);
                return RETK_E_FORMAT;
            }
            status = retk_pe_map(binary, (uint32_t)thunk_address, entry_size,
                                 &slot);
            if (status != RETK_OK) {
                free(imports);
                return status;
            }
            value = entry_size == 8u ? retk_pe_rd64(slot)
                                     : retk_pe_rd32(slot);
            if (value == 0u) {
                break;
            }

            memset(&item, 0, sizeof(item));
            item.module = module;
            if ((value & high_bit) != 0u) {
                item.by_ordinal = 1;
                item.ordinal = (uint16_t)(value & 0xffffu);
            } else {
                uint64_t name_address = value & 0x7fffffffull;
                const char *name;

                if (name_address > UINT32_MAX - 2u) {
                    retk_error_set(RETK_E_FORMAT,
                                   "import name RVA overflows");
                    free(imports);
                    return RETK_E_FORMAT;
                }
                status = retk_pe_cstring(binary,
                                         (uint32_t)name_address + 2u, &name);
                if (status != RETK_OK) {
                    free(imports);
                    return status;
                }
                item.name = name;
            }

            iat_va = binary->image_base + (uint64_t)first_thunk_rva +
                     thunk_offset;
            if (iat_va < binary->image_base) {
                retk_error_set(RETK_E_FORMAT, "IAT address overflows");
                free(imports);
                return RETK_E_FORMAT;
            }
            item.iat_va = iat_va;

            status = retk_pe_push_import(&imports, &import_count,
                                         &import_capacity, item);
            if (status != RETK_OK) {
                free(imports);
                return status;
            }
        }
        if (thunk_index == RETK_PE_MAX_THUNKS) {
            retk_error_set(RETK_E_FORMAT,
                           "import thunk table is not terminated");
            free(imports);
            return RETK_E_FORMAT;
        }
    }

    if (!terminated) {
        retk_error_set(RETK_E_FORMAT,
                       "import descriptor table is not terminated");
        free(imports);
        return RETK_E_FORMAT;
    }

    if (import_count == 0u) {
        free(imports);
        return RETK_OK;
    }
    binary->imports = imports;
    binary->import_count = import_count;
    return RETK_OK;
}

retk_status_t retk_pe_parse(retk_binary_t *binary)
{
    const uint8_t *file;
    size_t file_size;
    uint32_t lfanew;
    const uint8_t *signature;
    const uint8_t *coff;
    uint16_t machine;
    uint16_t section_count;
    uint16_t optional_size;
    uint32_t symbol_table_offset;
    uint32_t symbol_count;
    uint64_t coff_string_offset = 0;
    uint32_t coff_string_size = 0;
    const uint8_t *optional;
    uint16_t magic;
    uint8_t is_pe32;
    uint32_t directory_count;
    uint32_t max_directories;
    const uint8_t *directories = NULL;
    size_t section_table_offset;
    retk_segment_t *segments;
    retk_section_t *sections;
    char *name_pool;
    uint64_t image_base;
    uint64_t entry_rva;
    size_t index;
    retk_status_t status;

    if (binary == NULL || binary->file == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    file = binary->file;
    file_size = binary->file_size;

    if (file_size < RETK_PE_DOS_HEADER_SIZE) {
        retk_error_set(RETK_E_FORMAT, "truncated DOS header");
        return RETK_E_FORMAT;
    }
    if (file[0] != 'M' || file[1] != 'Z') {
        retk_error_set(RETK_E_FORMAT, "not an MZ image");
        return RETK_E_FORMAT;
    }

    lfanew = retk_pe_rd32(file + 0x3c);
    if (!retk_pe_range_ok(lfanew, 24u, file_size)) {
        retk_error_set(RETK_E_FORMAT, "e_lfanew outside the image");
        return RETK_E_FORMAT;
    }
    signature = file + lfanew;
    if (memcmp(signature, "PE\0\0", 4) != 0) {
        retk_error_set(RETK_E_FORMAT, "missing PE signature");
        return RETK_E_FORMAT;
    }

    coff = signature + 4;
    machine = retk_pe_rd16(coff);
    section_count = retk_pe_rd16(coff + 2);
    symbol_table_offset = retk_pe_rd32(coff + 8);
    symbol_count = retk_pe_rd32(coff + 12);
    optional_size = retk_pe_rd16(coff + 16);

    if (symbol_table_offset != 0u) {
        uint64_t string_offset =
            (uint64_t)symbol_table_offset + (uint64_t)symbol_count * 18u;

        if (!retk_pe_range_ok(string_offset, 4u, file_size)) {
            retk_error_set(RETK_E_FORMAT, "COFF string table outside image");
            return RETK_E_FORMAT;
        }
        coff_string_size = retk_pe_rd32(file + string_offset);
        if (coff_string_size < 4u ||
            !retk_pe_range_ok(string_offset, coff_string_size, file_size)) {
            retk_error_set(RETK_E_FORMAT, "COFF string table is malformed");
            return RETK_E_FORMAT;
        }
        coff_string_offset = string_offset;
    }

    switch (machine) {
    case RETK_PE_MACHINE_I386:
        binary->arch = RETK_ARCH_X86;
        break;
    case RETK_PE_MACHINE_AMD64:
        binary->arch = RETK_ARCH_X86_64;
        break;
    case RETK_PE_MACHINE_ARM64:
        binary->arch = RETK_ARCH_ARM64;
        break;
    default:
        retk_error_set(RETK_E_ARCH, "unsupported PE machine 0x%04x",
                       (unsigned)machine);
        return RETK_E_ARCH;
    }

    if (section_count == 0u) {
        retk_error_set(RETK_E_FORMAT, "PE image has no sections");
        return RETK_E_FORMAT;
    }
    if (section_count > RETK_PE_MAX_SECTIONS) {
        retk_error_set(RETK_E_FORMAT,
                       "section count %u exceeds the %u section limit",
                       (unsigned)section_count,
                       (unsigned)RETK_PE_MAX_SECTIONS);
        return RETK_E_FORMAT;
    }

    optional = coff + RETK_PE_COFF_HEADER_SIZE;
    if (!retk_pe_range_ok((uint64_t)(optional - file), optional_size,
                          file_size)) {
        retk_error_set(RETK_E_FORMAT, "optional header outside the image");
        return RETK_E_FORMAT;
    }
    if (optional_size < 2u) {
        retk_error_set(RETK_E_FORMAT, "truncated optional header");
        return RETK_E_FORMAT;
    }

    magic = retk_pe_rd16(optional);
    if (magic == RETK_PE_MAGIC32) {
        is_pe32 = 1;
    } else if (magic == RETK_PE_MAGIC64) {
        is_pe32 = 0;
    } else {
        retk_error_set(RETK_E_FORMAT, "unsupported PE optional magic 0x%04x",
                       (unsigned)magic);
        return RETK_E_FORMAT;
    }
    if (is_pe32 && binary->arch != RETK_ARCH_X86) {
        retk_error_set(RETK_E_ARCH, "PE32 image with a 64-bit machine type");
        return RETK_E_ARCH;
    }
    if (!is_pe32 && binary->arch == RETK_ARCH_X86) {
        retk_error_set(RETK_E_ARCH, "PE32+ image with a 32-bit machine type");
        return RETK_E_ARCH;
    }

    if (optional_size < (is_pe32 ? 96u : 112u)) {
        retk_error_set(RETK_E_FORMAT,
                       "optional header is too small for data directories");
        return RETK_E_FORMAT;
    }

    entry_rva = retk_pe_rd32(optional + 16);
    image_base = is_pe32 ? (uint64_t)retk_pe_rd32(optional + 28)
                         : retk_pe_rd64(optional + 24);

    directory_count = retk_pe_rd32(optional + (is_pe32 ? 92u : 108u));
    max_directories = (uint32_t)((optional_size - (is_pe32 ? 96u : 112u)) / 8u);
    if (directory_count > max_directories) {
        directory_count = max_directories;
    }
    if (directory_count > 16u) {
        directory_count = 16u;
    }
    if (directory_count > 0u) {
        directories = optional + (is_pe32 ? 96u : 112u);
    }

    section_table_offset = (size_t)(optional - file) + optional_size;
    if (!retk_pe_range_ok(section_table_offset,
                          (uint64_t)section_count * RETK_PE_SECTION_HEADER_SIZE,
                          file_size)) {
        retk_error_set(RETK_E_FORMAT, "section table outside the image");
        return RETK_E_FORMAT;
    }

    segments = (retk_segment_t *)calloc(section_count, sizeof(*segments));
    sections = (retk_section_t *)calloc(section_count, sizeof(*sections));
    name_pool = (char *)calloc(section_count, 256u);
    if (segments == NULL || sections == NULL || name_pool == NULL) {
        free(segments);
        free(sections);
        free(name_pool);
        retk_error_set(RETK_E_OUT_OF_MEMORY,
                       "PE section table allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }

    for (index = 0; index < section_count; index++) {
        const uint8_t *header =
            file + section_table_offset + index * RETK_PE_SECTION_HEADER_SIZE;
        const uint8_t *raw_name = header;
        char *name = name_pool + index * 256u;
        size_t name_length = 0;
        int resolved = 0;
        uint32_t virtual_size = retk_pe_rd32(header + 8);
        uint32_t virtual_address = retk_pe_rd32(header + 12);
        uint32_t raw_size = retk_pe_rd32(header + 16);
        uint32_t raw_offset = retk_pe_rd32(header + 20);
        uint32_t characteristics = retk_pe_rd32(header + 36);
        uint64_t section_va;
        uint64_t memory_size;

        if (raw_name[0] == '/') {
            uint64_t offset = 0;
            size_t digits = 1;

            while (digits < 8u && raw_name[digits] >= '0' &&
                   raw_name[digits] <= '9') {
                offset = offset * 10u + (uint64_t)(raw_name[digits] - '0');
                if (offset > coff_string_size) {
                    break;
                }
                digits++;
            }
            if (digits > 1u) {
                const uint8_t *candidate;
                const uint8_t *nul;
                size_t available;

                if (coff_string_offset == 0u || offset < 4u ||
                    offset >= coff_string_size) {
                    retk_error_set(RETK_E_FORMAT,
                                   "section %zu long name is out of range",
                                   index);
                    free(segments);
                    free(sections);
                    free(name_pool);
                    return RETK_E_FORMAT;
                }
                candidate = file + coff_string_offset + offset;
                available = (size_t)(coff_string_size - offset);
                nul = (const uint8_t *)memchr(candidate, '\0', available);
                if (nul == NULL) {
                    retk_error_set(RETK_E_FORMAT,
                                   "section %zu long name is unterminated",
                                   index);
                    free(segments);
                    free(sections);
                    free(name_pool);
                    return RETK_E_FORMAT;
                }
                name_length = (size_t)(nul - candidate);
                if (name_length >= 256u) {
                    retk_error_set(RETK_E_FORMAT,
                                   "section %zu long name is too long", index);
                    free(segments);
                    free(sections);
                    free(name_pool);
                    return RETK_E_FORMAT;
                }
                memcpy(name, candidate, name_length);
                name[name_length] = '\0';
                resolved = 1;
            }
        }
        if (!resolved) {
            while (name_length < 8u && raw_name[name_length] != '\0') {
                name[name_length] = (char)raw_name[name_length];
                name_length++;
            }
            name[name_length] = '\0';
        }

        if (raw_size > 0u &&
            !retk_pe_range_ok(raw_offset, raw_size, file_size)) {
            retk_error_set(RETK_E_FORMAT,
                           "section %zu raw range outside the image", index);
            free(segments);
            free(sections);
            free(name_pool);
            return RETK_E_FORMAT;
        }
        if ((uint64_t)virtual_address + virtual_size > UINT32_MAX ||
            image_base > UINT64_MAX - virtual_address) {
            retk_error_set(RETK_E_FORMAT,
                           "section %zu virtual range overflows", index);
            free(segments);
            free(sections);
            free(name_pool);
            return RETK_E_FORMAT;
        }
        section_va = image_base + virtual_address;
        memory_size = virtual_size > raw_size ? virtual_size : raw_size;

        segments[index].vaddr = section_va;
        segments[index].offset = raw_offset;
        segments[index].filesz = raw_size;
        segments[index].memsz = memory_size;
        segments[index].flags = characteristics;

        sections[index].name = name;
        sections[index].va = section_va;
        sections[index].offset = raw_offset;
        sections[index].size = raw_size;
        sections[index].type = 0;
        sections[index].flags = characteristics;
    }

    if ((uint64_t)entry_rva > UINT64_MAX - image_base) {
        free(segments);
        free(sections);
        free(name_pool);
        retk_error_set(RETK_E_FORMAT, "entry point overflows");
        return RETK_E_FORMAT;
    }

    binary->format = RETK_FORMAT_PE;
    binary->little_endian = 1;
    binary->image_base = image_base;
    binary->entry = image_base + entry_rva;
    binary->segments = segments;
    binary->segment_count = section_count;
    binary->sections = sections;
    binary->section_count = section_count;
    binary->section_name_pool = name_pool;

    if (directory_count > 0u) {
        status = retk_pe_parse_exports(binary, retk_pe_rd32(directories),
                                       retk_pe_rd32(directories + 4));
        if (status != RETK_OK) {
            return status;
        }
    }
    if (directory_count > 1u) {
        status = retk_pe_parse_imports(binary, retk_pe_rd32(directories + 8),
                                       retk_pe_rd32(directories + 12));
        if (status != RETK_OK) {
            return status;
        }
    }
    return RETK_OK;
}
