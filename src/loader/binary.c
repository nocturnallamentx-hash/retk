/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "loader/internal.h"

static char *retk_copy_path(const char *path)
{
    size_t length;
    char *copy;

    if (path == NULL) {
        return NULL;
    }
    length = strlen(path);
    copy = (char *)malloc(length + 1u);
    if (copy != NULL) {
        memcpy(copy, path, length + 1u);
    }
    return copy;
}

retk_status_t retk_binary_open(retk_context_t *ctx, const char *path,
                               retk_binary_t **out)
{
    retk_binary_t *binary;
    retk_status_t status;

    if (ctx == NULL || path == NULL || path[0] == '\0' || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "binary open requires a context and a path");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;

    binary = (retk_binary_t *)calloc(1, sizeof(*binary));
    if (binary == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "binary handle allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }

    binary->path = retk_copy_path(path);
    if (binary->path == NULL) {
        free(binary);
        retk_error_set(RETK_E_OUT_OF_MEMORY, "binary path allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }

    status = retk_loader_read_file(path, &binary->file, &binary->file_size);
    if (status != RETK_OK) {
        free(binary->path);
        free(binary);
        return status;
    }
    retk_sha256_buffer(binary->file, binary->file_size, binary->sha256);

    if (binary->file_size >= 4u &&
        memcmp(binary->file, "\x7f" "ELF", 4) == 0) {
        status = retk_elf_parse(binary);
    } else if (binary->file_size >= 2u && binary->file[0] == 'M' &&
               binary->file[1] == 'Z') {
        status = retk_pe_parse(binary);
    } else {
        retk_error_set(RETK_E_FORMAT,
                       "'%s' is neither ELF nor PE", path);
        retk_binary_close(binary);
        return RETK_E_FORMAT;
    }
    if (status != RETK_OK) {
        retk_binary_close(binary);
        return status;
    }

    status = retk_loader_extract_strings(binary);
    if (status != RETK_OK) {
        retk_binary_close(binary);
        return status;
    }

    RETK_LOG(ctx, RETK_LOG_DEBUG, "loaded '%s' (%zu bytes, %zu segments)", path,
             binary->file_size, binary->segment_count);
    *out = binary;
    return RETK_OK;
}

void retk_binary_close(retk_binary_t *binary)
{
    if (binary == NULL) {
        return;
    }
    free(binary->strings);
    free(binary->imports);
    free(binary->symbols);
    free(binary->section_name_pool);
    free(binary->sections);
    free(binary->segments);
    free(binary->file);
    free(binary->path);
    free(binary);
}

retk_status_t retk_binary_entry(const retk_binary_t *binary, uint64_t *out)
{
    if (binary == NULL || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "binary handle is NULL");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = binary->entry;
    return RETK_OK;
}

retk_status_t retk_binary_format(const retk_binary_t *binary,
                                 retk_format_t *out)
{
    if (binary == NULL || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "binary handle is NULL");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = binary->format;
    return RETK_OK;
}

retk_status_t retk_binary_arch(const retk_binary_t *binary, retk_arch_t *out)
{
    if (binary == NULL || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "binary handle is NULL");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = binary->arch;
    return RETK_OK;
}

const char *retk_binary_path(const retk_binary_t *binary)
{
    return binary != NULL ? binary->path : NULL;
}

retk_status_t retk_binary_read(const retk_binary_t *binary, uint64_t va,
                               void *dst, size_t len, size_t *out_read)
{
    uint8_t *cursor;
    uint64_t address;
    size_t remaining;
    size_t total = 0;
    size_t index;

    if (binary == NULL || dst == NULL || len == 0 || out_read == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "invalid binary read request");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out_read = 0;

    cursor = (uint8_t *)dst;
    address = va;
    remaining = len;

    for (index = 0; index < binary->segment_count && remaining > 0; index++) {
        const retk_segment_t *segment = &binary->segments[index];
        uint64_t segment_end;
        uint64_t offset;
        uint64_t available;
        size_t take;

        if (segment->filesz == 0u) {
            continue;
        }
        segment_end = segment->vaddr + segment->filesz;
        if (address < segment->vaddr || address >= segment_end) {
            continue;
        }

        offset = segment->offset + (address - segment->vaddr);
        available = segment_end - address;
        take = available < (uint64_t)remaining ? (size_t)available : remaining;

        memcpy(cursor, binary->file + offset, take);
        cursor += take;
        address += (uint64_t)take;
        remaining -= take;
        total += take;
    }

    *out_read = total;
    if (total == 0u) {
        retk_error_set_address(RETK_E_NOT_FOUND, va,
                               "virtual address is not file-backed");
        return RETK_E_NOT_FOUND;
    }
    return RETK_OK;
}

size_t retk_binary_section_count(const retk_binary_t *binary)
{
    return binary != NULL ? binary->section_count : 0u;
}

retk_status_t retk_binary_section_at(const retk_binary_t *binary, size_t index,
                                     retk_section_t *out)
{
    if (binary == NULL || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "section lookup requires a binary and an output");
        return RETK_E_INVALID_ARGUMENT;
    }
    if (index >= binary->section_count) {
        retk_error_set(RETK_E_NOT_FOUND, "section index %zu is out of range",
                       index);
        return RETK_E_NOT_FOUND;
    }
    *out = binary->sections[index];
    return RETK_OK;
}

size_t retk_binary_symbol_count(const retk_binary_t *binary)
{
    return binary != NULL ? binary->symbol_count : 0u;
}

retk_status_t retk_binary_symbol_at(const retk_binary_t *binary, size_t index,
                                    retk_symbol_t *out)
{
    if (binary == NULL || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "symbol lookup requires a binary and an output");
        return RETK_E_INVALID_ARGUMENT;
    }
    if (index >= binary->symbol_count) {
        retk_error_set(RETK_E_NOT_FOUND, "symbol index %zu is out of range",
                       index);
        return RETK_E_NOT_FOUND;
    }
    *out = binary->symbols[index];
    return RETK_OK;
}

size_t retk_binary_import_count(const retk_binary_t *binary)
{
    return binary != NULL ? binary->import_count : 0u;
}

retk_status_t retk_binary_import_at(const retk_binary_t *binary, size_t index,
                                    retk_import_t *out)
{
    if (binary == NULL || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "import lookup requires a binary and an output");
        return RETK_E_INVALID_ARGUMENT;
    }
    if (index >= binary->import_count) {
        retk_error_set(RETK_E_NOT_FOUND, "import index %zu is out of range",
                       index);
        return RETK_E_NOT_FOUND;
    }
    *out = binary->imports[index];
    return RETK_OK;
}

size_t retk_binary_string_count(const retk_binary_t *binary)
{
    return binary != NULL ? binary->string_count : 0u;
}

retk_status_t retk_binary_string_at(const retk_binary_t *binary, size_t index,
                                    retk_string_t *out)
{
    if (binary == NULL || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "string lookup requires a binary and an output");
        return RETK_E_INVALID_ARGUMENT;
    }
    if (index >= binary->string_count) {
        retk_error_set(RETK_E_NOT_FOUND, "string index %zu is out of range",
                       index);
        return RETK_E_NOT_FOUND;
    }
    *out = binary->strings[index];
    return RETK_OK;
}

retk_status_t retk_binary_sha256(const retk_binary_t *binary, char *out_hex,
                                 size_t out_size)
{
    static const char digits[] = "0123456789abcdef";
    size_t index;

    if (binary == NULL || out_hex == NULL || out_size < RETK_SHA256_HEX_SIZE) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "sha256 needs a binary and a 65-byte output buffer");
        return RETK_E_INVALID_ARGUMENT;
    }
    for (index = 0; index < 32u; index++) {
        out_hex[index * 2u] = digits[binary->sha256[index] >> 4];
        out_hex[index * 2u + 1u] = digits[binary->sha256[index] & 0x0fu];
    }
    out_hex[64] = '\0';
    return RETK_OK;
}
