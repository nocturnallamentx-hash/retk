/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "loader/internal.h"

#define RETK_MIN_STRING_LENGTH 4u
#define RETK_MAX_STRING_LENGTH 1024u
typedef struct {
    size_t   *order;
    size_t    count;
} retk_segment_order_t;

/*
 * qsort_r is not portable across the toolchains this project targets, so the
 * segment indices are sorted with a small insertion sort: the segment count is
 * capped at RETK_LOADER_MAX_SEGMENTS (1024).
 */
static void retk_string_sort_segments(retk_segment_order_t *order,
                                      const retk_segment_t *segments)
{
    size_t i;

    for (i = 1; i < order->count; i++) {
        size_t key = order->order[i];
        size_t j = i;

        while (j > 0 && segments[order->order[j - 1]].offset >
                            segments[key].offset) {
            order->order[j] = order->order[j - 1];
            --j;
        }
        order->order[j] = key;
    }
}

static retk_status_t retk_string_push(retk_string_t **strings, size_t *count,
                                      size_t *capacity, retk_string_t value)
{
    if (*count == RETK_LOADER_MAX_STRINGS) {
        retk_error_set(RETK_E_FORMAT, "string count exceeds the %u limit",
                       (unsigned)RETK_LOADER_MAX_STRINGS);
        return RETK_E_FORMAT;
    }
    if (*count == *capacity) {
        size_t next = *capacity == 0u ? 256u : *capacity * 2u;
        retk_string_t *grown;

        if (next > RETK_LOADER_MAX_STRINGS || next < *capacity) {
            next = RETK_LOADER_MAX_STRINGS;
        }
        grown = (retk_string_t *)realloc(*strings, next * sizeof(**strings));
        if (grown == NULL) {
            retk_error_set(RETK_E_OUT_OF_MEMORY,
                           "string table allocation failed");
            return RETK_E_OUT_OF_MEMORY;
        }
        *strings = grown;
        *capacity = next;
    }
    (*strings)[*count] = value;
    (*count)++;
    return RETK_OK;
}

static int retk_string_printable(uint8_t byte)
{
    return byte >= 0x20u && byte <= 0x7eu;
}

static int retk_string_segment_executable(const retk_binary_t *binary,
                                          const retk_segment_t *segment)
{
    if (binary->format == RETK_FORMAT_ELF) {
        return (segment->flags & RETK_LOADER_ELF_PF_X) != 0u;
    }
    if (binary->format == RETK_FORMAT_PE) {
        return (segment->flags & RETK_LOADER_PE_SCN_MEM_EXECUTE) != 0u;
    }
    return 0;
}

static retk_status_t retk_string_scan_range(const retk_binary_t *binary,
                                            const retk_segment_t *segment,
                                            uint64_t start, uint64_t end,
                                            retk_string_t **strings,
                                            size_t *count, size_t *capacity)
{
    uint64_t position = start;

    while (position < end) {
        const uint8_t *bytes = binary->file + position;
        uint64_t available = end - position;
        uint64_t run = 0;

        if (!retk_string_printable(bytes[0])) {
            position++;
            continue;
        }
        while (run < available && retk_string_printable(bytes[run])) {
            run++;
        }
        if (run >= RETK_MIN_STRING_LENGTH) {
            uint64_t length = run;
            retk_string_t item;
            retk_status_t status;

            if (length > RETK_MAX_STRING_LENGTH) {
                length = RETK_MAX_STRING_LENGTH;
            }
            item.bytes = (const char *)bytes;
            item.va = segment->vaddr + (position - segment->offset);
            item.length = (uint32_t)length;
            status = retk_string_push(strings, count, capacity, item);
            if (status != RETK_OK) {
                return status;
            }
        }
        position += run;
    }
    return RETK_OK;
}

retk_status_t retk_loader_extract_strings(const retk_binary_t *binary)
{
    retk_segment_order_t order;
    retk_string_t *strings = NULL;
    size_t string_count = 0;
    size_t string_capacity = 0;
    uint64_t scanned = 0;
    size_t index;
    retk_status_t status = RETK_OK;

    if (binary == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (binary->segment_count == 0u) {
        return RETK_OK;
    }

    order.order = (size_t *)malloc(binary->segment_count * sizeof(size_t));
    if (order.order == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY,
                       "segment order allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }
    order.count = 0;
    for (index = 0; index < binary->segment_count; index++) {
        const retk_segment_t *segment = &binary->segments[index];

        if (segment->filesz == 0u ||
            retk_string_segment_executable(binary, segment)) {
            continue;
        }
        if (segment->offset > (uint64_t)binary->file_size ||
            segment->filesz > (uint64_t)binary->file_size - segment->offset) {
            retk_error_set(RETK_E_FORMAT,
                           "segment %zu file range outside the image", index);
            free(order.order);
            return RETK_E_FORMAT;
        }
        order.order[order.count] = index;
        order.count++;
    }

    retk_string_sort_segments(&order, binary->segments);

    for (index = 0; index < order.count && status == RETK_OK; index++) {
        const retk_segment_t *segment = &binary->segments[order.order[index]];
        uint64_t start = segment->offset;
        uint64_t end = segment->offset + segment->filesz;

        if (start < scanned) {
            start = scanned;
        }
        if (start >= end) {
            continue;
        }
        status = retk_string_scan_range(binary, segment, start, end, &strings,
                                        &string_count, &string_capacity);
        scanned = end;
    }

    free(order.order);
    if (status != RETK_OK) {
        free(strings);
        return status;
    }
    if (string_count == 0u) {
        free(strings);
        return RETK_OK;
    }

    binary->string_cache->strings = strings;
    binary->string_cache->string_count = string_count;
    return RETK_OK;
}

retk_status_t retk_loader_ensure_strings(const retk_binary_t *binary)
{
    retk_status_t status = RETK_OK;
    retk_string_cache_t *cache;

    if (binary == NULL || binary->string_cache == NULL ||
        !binary->string_cache->mutex_initialized) {
        return RETK_E_INVALID_ARGUMENT;
    }
    cache = binary->string_cache;
    retk_mutex_lock(&cache->mutex);
    if (!cache->loaded) {
        status = retk_loader_extract_strings(binary);
        if (status == RETK_OK) {
            cache->loaded = 1;
        }
    }
    retk_mutex_unlock(&cache->mutex);
    return status;
}
