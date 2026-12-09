/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_JSON_WRITER_H
#define RETK_JSON_WRITER_H

#include <stddef.h>
#include <stdint.h>

#define RETK_JSON_MAX_DEPTH 32

/*
 * Bounded, allocation-free JSON writer. Every call returns 0 on success and
 * -1 once the output buffer is full; a failed writer stays failed and never
 * emits partial syntax.
 */
typedef struct {
    char         *buf;
    size_t        cap;
    size_t        len;
    int           failed;
    unsigned      depth;
    unsigned char kind[RETK_JSON_MAX_DEPTH];     /* 'o' object, 'a' array */
    unsigned char has_item[RETK_JSON_MAX_DEPTH];
} retk_json_writer_t;

void retk_json_init(retk_json_writer_t *writer, char *buf, size_t cap);

int retk_json_begin_object(retk_json_writer_t *writer);
int retk_json_end_object(retk_json_writer_t *writer);
int retk_json_begin_array(retk_json_writer_t *writer);
int retk_json_end_array(retk_json_writer_t *writer);
int retk_json_key(retk_json_writer_t *writer, const char *key);
int retk_json_string(retk_json_writer_t *writer, const char *value);
int retk_json_int64(retk_json_writer_t *writer, int64_t value);
int retk_json_uint64(retk_json_writer_t *writer, uint64_t value);
int retk_json_bool(retk_json_writer_t *writer, int value);
/*
 * Emits already-valid JSON verbatim. Used to splice a structured payload that
 * was serialized separately; the caller owns its validity.
 */
int retk_json_raw(retk_json_writer_t *writer, const char *raw);
int retk_json_finish(retk_json_writer_t *writer);

#endif /* RETK_JSON_WRITER_H */
