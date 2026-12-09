/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <string.h>

#include "core/internal.h"
#include "test.h"

int main(void)
{
    retk_arena_t arena;
    void *first;
    void *aligned;
    void *big;
    char *copy;

    retk_arena_init(&arena, 256);
    RETK_REQUIRE(arena.head == NULL);
    RETK_REQUIRE(arena.block_size == 256);

    first = retk_arena_alloc(&arena, 1, 1);
    RETK_REQUIRE(first != NULL);
    RETK_CHECK((((uintptr_t)first) % 16u) == 0);

    aligned = retk_arena_alloc(&arena, 7, 16);
    RETK_REQUIRE(aligned != NULL);
    RETK_CHECK((((uintptr_t)aligned) % 16u) == 0);
    RETK_CHECK((uintptr_t)aligned > (uintptr_t)first);

    copy = retk_arena_strdup(&arena, "retk-arena");
    RETK_REQUIRE(copy != NULL);
    RETK_CHECK(strcmp(copy, "retk-arena") == 0);

    RETK_CHECK(retk_arena_alloc(&arena, 0, 1) == NULL);
    RETK_CHECK(retk_arena_alloc(&arena, 8, 3) == NULL);
    RETK_CHECK(retk_arena_alloc(&arena, 8, 0) == NULL);
    RETK_CHECK(retk_arena_alloc(&arena, (size_t)-1, 1) == NULL);

    big = retk_arena_alloc(&arena, 300, 4096);
    RETK_REQUIRE(big != NULL);
    RETK_CHECK((((uintptr_t)big) % 4096u) == 0);

    {
        size_t blocks = 0;
        retk_arena_block_t *block = arena.head;

        while (block != NULL) {
            blocks++;
            block = block->next;
        }
        RETK_CHECK(blocks >= 2);
    }

    retk_arena_reset(&arena);
    RETK_CHECK(arena.head == NULL);
    RETK_CHECK(retk_arena_alloc(&arena, 32, 8) != NULL);

    retk_arena_destroy(&arena);
    RETK_CHECK(arena.head == NULL);
    RETK_CHECK(retk_arena_alloc(&arena, 32, 8) != NULL);

    retk_arena_destroy(&arena);
    RETK_TEST_END();
}
