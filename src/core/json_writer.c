/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <string.h>

#include "core/json_writer.h"

void retk_json_init(retk_json_writer_t *writer, char *buf, size_t cap)
{
    if (writer == NULL) {
        return;
    }
    writer->buf = buf;
    writer->cap = cap;
    writer->len = 0;
    writer->failed = (buf == NULL || cap == 0) ? 1 : 0;
    writer->depth = 0;
    memset(writer->kind, 0, sizeof(writer->kind));
    memset(writer->has_item, 0, sizeof(writer->has_item));
    if (!writer->failed) {
        buf[0] = '\0';
    }
}

static int retk_json_putc(retk_json_writer_t *writer, char value)
{
    if (writer->failed) {
        return -1;
    }
    if (writer->len + 1u >= writer->cap) {
        writer->failed = 1;
        return -1;
    }
    writer->buf[writer->len++] = value;
    writer->buf[writer->len] = '\0';
    return 0;
}

static int retk_json_put_raw(retk_json_writer_t *writer, const char *text)
{
    while (*text != '\0') {
        if (retk_json_putc(writer, *text++) != 0) {
            return -1;
        }
    }
    return 0;
}

static int retk_json_escape(retk_json_writer_t *writer, const char *value)
{
    static const char hex[] = "0123456789abcdef";
    const unsigned char *cursor = (const unsigned char *)value;

    while (*cursor != '\0') {
        unsigned char byte = *cursor++;

        switch (byte) {
        case '"':
            if (retk_json_put_raw(writer, "\\\"") != 0) {
                return -1;
            }
            break;
        case '\\':
            if (retk_json_put_raw(writer, "\\\\") != 0) {
                return -1;
            }
            break;
        case '\n':
            if (retk_json_put_raw(writer, "\\n") != 0) {
                return -1;
            }
            break;
        case '\r':
            if (retk_json_put_raw(writer, "\\r") != 0) {
                return -1;
            }
            break;
        case '\t':
            if (retk_json_put_raw(writer, "\\t") != 0) {
                return -1;
            }
            break;
        case '\b':
            if (retk_json_put_raw(writer, "\\b") != 0) {
                return -1;
            }
            break;
        case '\f':
            if (retk_json_put_raw(writer, "\\f") != 0) {
                return -1;
            }
            break;
        default:
            if (byte < 0x20u) {
                if (retk_json_put_raw(writer, "\\u00") != 0 ||
                    retk_json_putc(writer, hex[(byte >> 4) & 0x0Fu]) != 0 ||
                    retk_json_putc(writer, hex[byte & 0x0Fu]) != 0) {
                    return -1;
                }
            } else if (retk_json_putc(writer, (char)byte) != 0) {
                return -1;
            }
            break;
        }
    }
    return 0;
}

static int retk_json_before_value(retk_json_writer_t *writer)
{
    if (writer->failed) {
        return -1;
    }
    if (writer->depth == 0) {
        return 0;
    }
    /* Object members already wrote their comma in retk_json_key(). */
    if (writer->kind[writer->depth - 1u] == 'a') {
        if (writer->has_item[writer->depth - 1u]) {
            if (retk_json_putc(writer, ',') != 0) {
                return -1;
            }
        }
        writer->has_item[writer->depth - 1u] = 1;
    }
    return 0;
}

static int retk_json_open(retk_json_writer_t *writer, char open, char kind)
{
    if (retk_json_before_value(writer) != 0) {
        return -1;
    }
    if (writer->depth >= RETK_JSON_MAX_DEPTH) {
        writer->failed = 1;
        return -1;
    }
    if (retk_json_putc(writer, open) != 0) {
        return -1;
    }
    writer->kind[writer->depth] = (unsigned char)kind;
    writer->has_item[writer->depth] = 0;
    writer->depth++;
    return 0;
}

static int retk_json_close(retk_json_writer_t *writer, char close,
                           char expected_kind)
{
    if (writer->failed || writer->depth == 0 ||
        writer->kind[writer->depth - 1u] != (unsigned char)expected_kind) {
        writer->failed = 1;
        return -1;
    }
    writer->depth--;
    return retk_json_putc(writer, close);
}

int retk_json_begin_object(retk_json_writer_t *writer)
{
    return retk_json_open(writer, '{', 'o');
}

int retk_json_end_object(retk_json_writer_t *writer)
{
    return retk_json_close(writer, '}', 'o');
}

int retk_json_begin_array(retk_json_writer_t *writer)
{
    return retk_json_open(writer, '[', 'a');
}

int retk_json_end_array(retk_json_writer_t *writer)
{
    return retk_json_close(writer, ']', 'a');
}

int retk_json_key(retk_json_writer_t *writer, const char *key)
{
    if (writer->failed || key == NULL || writer->depth == 0 ||
        writer->kind[writer->depth - 1u] != 'o') {
        writer->failed = 1;
        return -1;
    }
    if (writer->has_item[writer->depth - 1u] &&
        retk_json_putc(writer, ',') != 0) {
        return -1;
    }
    writer->has_item[writer->depth - 1u] = 1;
    if (retk_json_putc(writer, '"') != 0 ||
        retk_json_escape(writer, key) != 0 ||
        retk_json_put_raw(writer, "\":") != 0) {
        return -1;
    }
    return 0;
}

int retk_json_string(retk_json_writer_t *writer, const char *value)
{
    if (value == NULL || retk_json_before_value(writer) != 0) {
        writer->failed = 1;
        return -1;
    }
    if (retk_json_putc(writer, '"') != 0 ||
        retk_json_escape(writer, value) != 0) {
        return -1;
    }
    return retk_json_putc(writer, '"');
}

int retk_json_int64(retk_json_writer_t *writer, int64_t value)
{
    char text[32];

    if (retk_json_before_value(writer) != 0) {
        return -1;
    }
    (void)snprintf(text, sizeof(text), "%lld", (long long)value);
    return retk_json_put_raw(writer, text);
}

int retk_json_uint64(retk_json_writer_t *writer, uint64_t value)
{
    char text[32];

    if (retk_json_before_value(writer) != 0) {
        return -1;
    }
    (void)snprintf(text, sizeof(text), "%llu", (unsigned long long)value);
    return retk_json_put_raw(writer, text);
}

int retk_json_bool(retk_json_writer_t *writer, int value)
{
    if (retk_json_before_value(writer) != 0) {
        return -1;
    }
    return retk_json_put_raw(writer, value ? "true" : "false");
}

int retk_json_raw(retk_json_writer_t *writer, const char *raw)
{
    if (raw == NULL || retk_json_before_value(writer) != 0) {
        if (writer != NULL) {
            writer->failed = 1;
        }
        return -1;
    }
    return retk_json_put_raw(writer, raw);
}

int retk_json_finish(retk_json_writer_t *writer)
{
    if (writer == NULL || writer->failed || writer->depth != 0) {
        if (writer != NULL) {
            writer->failed = 1;
        }
        return -1;
    }
    if (writer->len >= writer->cap) {
        writer->failed = 1;
        return -1;
    }
    writer->buf[writer->len] = '\0';
    return 0;
}
