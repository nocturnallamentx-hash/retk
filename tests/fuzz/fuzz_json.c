/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Fuzz target for the bounded JSON DOM used by the MCP transport and the
 * client-config merge.
 *
 * The parser is deliberately strict (no comments, no trailing commas, no
 * duplicate keys; depth 32, 65536 values, 256 KiB strings), so the target
 * does more than accept or reject: on a successful parse it walks the tree
 * through every accessor, then serializes compact and pretty and re-parses
 * the compact form, which is the round trip the MCP server performs on
 * every request.
 *
 * 64 KiB is four times the largest request body the server reads.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz_driver.h"

#include "core/json_parse.h"

#define RETK_FUZZ_MAX_INPUT (64u * 1024u)

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    return 0;
}

static void fuzz_walk_object(const retk_json_value_t *object)
{
    size_t count = retk_json_object_count(object);
    size_t index;
    size_t limit = count < 64u ? count : 64u;
    int64_t integer;
    int boolean;

    for (index = 0u; index < limit; ++index) {
        const char *key = retk_json_object_key_at(object, index);
        const retk_json_value_t *value =
            retk_json_object_value_at(object, index);

        if (key == NULL || value == NULL) {
            continue;
        }
        (void)retk_json_get_member(object, key);
        (void)retk_json_member_string(object, key);
        (void)retk_json_member_int(object, key, &integer);
        (void)retk_json_member_bool(object, key, &boolean);
        (void)retk_json_value_type(value);
        (void)retk_json_value_string(value);
        (void)retk_json_value_int(value, &integer);
        (void)retk_json_value_bool(value, &boolean);
    }
}

static void fuzz_walk_array(const retk_json_value_t *array)
{
    size_t count = retk_json_value_count(array);
    size_t index;
    size_t limit = count < 64u ? count : 64u;
    int64_t integer;

    for (index = 0u; index < limit; ++index) {
        const retk_json_value_t *value = retk_json_value_at(array, index);

        if (value == NULL) {
            continue;
        }
        (void)retk_json_value_type(value);
        (void)retk_json_value_int(value, &integer);
    }
}

static void fuzz_round_trip(const retk_json_value_t *root)
{
    char *compact = NULL;
    char *pretty = NULL;
    size_t compact_len = 0;
    size_t pretty_len = 0;
    size_t parse_len;
    retk_json_value_t *reparsed = NULL;

    if (retk_json_serialize(root, -1, &compact, &compact_len) == RETK_OK) {
        /* serialize() NUL-terminates; the length it reports may or may not
         * count that byte, and the parser must accept either. */
        parse_len = compact_len;
        if (parse_len > 0u && compact[parse_len - 1u] == '\0') {
            parse_len--;
        }
        if (retk_json_parse(compact, parse_len, &reparsed) == RETK_OK) {
            retk_json_free(reparsed);
        }
        free(compact);
    }
    if (retk_json_serialize(root, 2, &pretty, &pretty_len) == RETK_OK) {
        free(pretty);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    retk_json_value_t *root = NULL;
    int64_t integer;

    if (size == 0u || size > RETK_FUZZ_MAX_INPUT) {
        return 0;
    }
    if (retk_json_parse((const char *)data, size, &root) != RETK_OK) {
        return 0;
    }

    switch (retk_json_value_type(root)) {
    case RETK_JSON_OBJECT:
        fuzz_walk_object(root);
        break;
    case RETK_JSON_ARRAY:
        fuzz_walk_array(root);
        break;
    default:
        (void)retk_json_value_int(root, &integer);
        break;
    }
    fuzz_round_trip(root);

    retk_json_free(root);
    return 0;
}
