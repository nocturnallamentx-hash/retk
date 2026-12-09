/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_JSON_PARSE_H
#define RETK_JSON_PARSE_H

#include <stddef.h>
#include <stdint.h>

#include "retk/status.h"

/*
 * Minimal bounded JSON DOM used by the MCP transport and the client-config
 * merge. It is deliberately strict: comments, trailing commas and duplicate
 * keys are rejected. Limits: depth 32, 65536 values, 256 KiB per string.
 *
 * Ownership: retk_json_parse allocates the tree; release it with
 * retk_json_free. All accessors return borrowed pointers that die with it.
 */
typedef enum {
    RETK_JSON_NULL = 0,
    RETK_JSON_BOOL,
    RETK_JSON_NUMBER,
    RETK_JSON_STRING,
    RETK_JSON_OBJECT,
    RETK_JSON_ARRAY
} retk_json_type_t;

typedef struct retk_json_value retk_json_value_t;

retk_status_t retk_json_parse(const char *text, size_t len,
                              retk_json_value_t **out);
void retk_json_free(retk_json_value_t *value);

retk_json_type_t retk_json_value_type(const retk_json_value_t *value);

const retk_json_value_t *retk_json_get_member(const retk_json_value_t *object,
                                              const char *key);
/* Mutable lookup for callers that are about to modify the result. */
retk_json_value_t *retk_json_get_member_mut(retk_json_value_t *object,
                                            const char *key);
const char *retk_json_member_string(const retk_json_value_t *object,
                                    const char *key);
int retk_json_member_int(const retk_json_value_t *object, const char *key,
                         int64_t *out);
int retk_json_member_bool(const retk_json_value_t *object, const char *key,
                          int *out);

const char *retk_json_value_string(const retk_json_value_t *value);
int retk_json_value_int(const retk_json_value_t *value, int64_t *out);
int retk_json_value_bool(const retk_json_value_t *value, int *out);
size_t retk_json_value_count(const retk_json_value_t *value);
const retk_json_value_t *retk_json_value_at(const retk_json_value_t *value,
                                            size_t index);

/* Object iteration in insertion order. Out-of-range indexes return NULL. */
size_t retk_json_object_count(const retk_json_value_t *object);
const char *retk_json_object_key_at(const retk_json_value_t *object,
                                    size_t index);
const retk_json_value_t *retk_json_object_value_at(
    const retk_json_value_t *object, size_t index);

/*
 * Mutation. Every constructor returns a malloc'd value owned by the caller.
 * retk_json_object_set, retk_json_array_push and retk_json_object_set_path
 * always consume `value`: on failure it is released and the call returns an
 * error. Existing keys are replaced in place, keeping their position.
 */
retk_json_value_t *retk_json_new_object(void);
retk_json_value_t *retk_json_new_array(void);
retk_json_value_t *retk_json_new_string(const char *text);
retk_json_value_t *retk_json_new_int(int64_t value);
retk_json_value_t *retk_json_new_bool(int value);

retk_status_t retk_json_object_set(retk_json_value_t *object, const char *key,
                                   retk_json_value_t *value);
retk_status_t retk_json_array_push(retk_json_value_t *array,
                                   retk_json_value_t *value);
/* Replaces the element at index. Consumes value on success and failure. */
retk_status_t retk_json_array_set(retk_json_value_t *array, size_t index,
                                  retk_json_value_t *value);

/*
 * Sets root[path[0]][path[1]]... = value, creating intermediate objects.
 * Path components must be non-empty and depth must be in [1, 8].
 */
#define RETK_JSON_PATH_MAX 8u
retk_status_t retk_json_object_set_path(retk_json_value_t *root,
                                        const char *const *path,
                                        size_t depth,
                                        retk_json_value_t *value);

/*
 * Serializes to a malloc'd NUL-terminated buffer. indent < 0 emits compact
 * JSON; indent >= 0 pretty-prints with that many spaces per level (capped at
 * 8). The exact byte length is stored in *out_len.
 */
retk_status_t retk_json_serialize(const retk_json_value_t *value, int indent,
                                  char **out, size_t *out_len);

#endif /* RETK_JSON_PARSE_H */
