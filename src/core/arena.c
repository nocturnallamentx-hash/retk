/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "core/internal.h"

#define RETK_ARENA_MAX_ALIGNMENT 4096u
#define RETK_ARENA_MAX_BLOCK (256u * 1024u * 1024u)

static int retk_is_power_of_two(size_t value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

static size_t retk_align_up(size_t value, size_t alignment)
{
    return (value + (alignment - 1)) & ~(alignment - 1);
}

void retk_arena_init(retk_arena_t *arena, size_t block_size)
{
    if (arena == NULL) {
        return;
    }
    arena->head = NULL;
    arena->block_size = block_size < 256u ? 256u : block_size;
}

void retk_arena_destroy(retk_arena_t *arena)
{
    retk_arena_block_t *block;

    if (arena == NULL) {
        return;
    }

    block = arena->head;
    while (block != NULL) {
        retk_arena_block_t *next = block->next;
        free(block);
        block = next;
    }
    arena->head = NULL;
}

void retk_arena_reset(retk_arena_t *arena)
{
    size_t block_size;

    if (arena == NULL) {
        return;
    }
    block_size = arena->block_size;
    retk_arena_destroy(arena);
    retk_arena_init(arena, block_size);
}

static retk_arena_block_t *retk_arena_new_block(size_t payload)
{
    retk_arena_block_t *block;
    size_t total;

    if (payload == 0 || payload > RETK_ARENA_MAX_BLOCK) {
        return NULL;
    }
    if (payload > SIZE_MAX - sizeof(retk_arena_block_t)) {
        return NULL;
    }
    total = sizeof(retk_arena_block_t) + payload;

    block = (retk_arena_block_t *)malloc(total);
    if (block == NULL) {
        return NULL;
    }

    block->next = NULL;
    block->used = 0;
    block->size = payload;
    block->data = (unsigned char *)block + sizeof(retk_arena_block_t);
    return block;
}

void *retk_arena_alloc(retk_arena_t *arena, size_t size, size_t alignment)
{
    retk_arena_block_t *block;
    size_t offset;

    if (arena == NULL || size == 0 || !retk_is_power_of_two(alignment) ||
        alignment > RETK_ARENA_MAX_ALIGNMENT) {
        return NULL;
    }
    if (size > RETK_ARENA_MAX_BLOCK || alignment - 1u > SIZE_MAX - size) {
        return NULL;
    }

    block = arena->head;
    if (block != NULL) {
        uintptr_t base = (uintptr_t)block->data;
        uintptr_t start = base + block->used;
        uintptr_t aligned =
            (start + (uintptr_t)(alignment - 1u)) & ~(uintptr_t)(alignment - 1u);

        offset = (size_t)(aligned - base);
        if (offset <= block->size && size <= block->size - offset) {
            block->used = offset + size;
            return (void *)aligned;
        }
    }

    {
        size_t payload = size;
        size_t slack = alignment - 1u;

        if (slack > SIZE_MAX - payload) {
            return NULL;
        }
        payload += slack;
        payload = retk_align_up(payload, 16u);
        if (payload < size) {
            return NULL;
        }
        if (payload < arena->block_size) {
            payload = arena->block_size;
        }

        block = retk_arena_new_block(payload);
        if (block == NULL) {
            return NULL;
        }
        block->next = arena->head;
        arena->head = block;
    }

    {
        uintptr_t base = (uintptr_t)block->data;
        uintptr_t aligned =
            (base + (uintptr_t)(alignment - 1u)) & ~(uintptr_t)(alignment - 1u);

        offset = (size_t)(aligned - base);
        block->used = offset + size;
        return (void *)aligned;
    }
}

char *retk_arena_strdup(retk_arena_t *arena, const char *text)
{
    size_t length;
    char *copy;

    if (arena == NULL || text == NULL) {
        return NULL;
    }
    length = strlen(text);
    if (length == SIZE_MAX) {
        return NULL;
    }
    copy = (char *)retk_arena_alloc(arena, length + 1u, 1u);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, text, length + 1u);
    return copy;
}
