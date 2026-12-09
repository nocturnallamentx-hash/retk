/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/internal.h"
#include "core/json_parse.h"

#define RETK_JSON_PARSE_MAX_DEPTH 32u
#define RETK_JSON_PARSE_MAX_VALUES 65536u
#define RETK_JSON_PARSE_MAX_STRING (256u * 1024u)
#define RETK_JSON_NUMBER_MAX 64u

typedef struct retk_json_member {
    char                   *key;
    retk_json_value_t      *value;
    struct retk_json_member *next;
} retk_json_member_t;

struct retk_json_value {
    retk_json_type_t type;
    union {
        int boolean;
        struct {
            int     is_int;
            int64_t integer;
            double  real;
        } number;
        struct {
            char  *text;
            size_t len;
        } string;
        struct {
            retk_json_member_t *head;
            retk_json_member_t *tail;
        } object;
        struct {
            retk_json_value_t **items;
            size_t              count;
            size_t              cap;
        } array;
    } as;
};

typedef struct {
    const char *begin;
    const char *cursor;
    const char *end;
    unsigned    depth;
    size_t      values;
} retk_json_parser_t;

/* ------------------------------------------------------------- allocation */

static retk_json_value_t *retk_json_alloc(retk_json_type_t type)
{
    retk_json_value_t *value =
        (retk_json_value_t *)calloc(1u, sizeof(*value));

    if (value == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "json: value allocation failed");
        return NULL;
    }
    value->type = type;
    return value;
}

static void retk_json_member_free(retk_json_member_t *member)
{
    while (member != NULL) {
        retk_json_member_t *next = member->next;

        free(member->key);
        retk_json_free(member->value);
        free(member);
        member = next;
    }
}

void retk_json_free(retk_json_value_t *value)
{
    if (value == NULL) {
        return;
    }
    switch (value->type) {
    case RETK_JSON_STRING:
        free(value->as.string.text);
        break;
    case RETK_JSON_OBJECT:
        retk_json_member_free(value->as.object.head);
        break;
    case RETK_JSON_ARRAY:
        for (size_t i = 0; i < value->as.array.count; ++i) {
            retk_json_free(value->as.array.items[i]);
        }
        free(value->as.array.items);
        break;
    default:
        break;
    }
    free(value);
}

/* --------------------------------------------------------------- parsing */

static retk_status_t retk_json_fail(retk_json_parser_t *parser,
                                    const char *what)
{
    retk_error_set(RETK_E_FORMAT, "json: %s at offset %zu", what,
                   (size_t)(parser->cursor - parser->begin));
    return RETK_E_FORMAT;
}

static void retk_json_skip_ws(retk_json_parser_t *parser)
{
    while (parser->cursor < parser->end) {
        char c = *parser->cursor;

        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
            break;
        }
        parser->cursor++;
    }
}

static retk_status_t retk_json_parse_value(retk_json_parser_t *parser,
                                           retk_json_value_t **out);

static int retk_json_hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int retk_json_parse_hex4(retk_json_parser_t *parser, uint32_t *out)
{
    uint32_t value = 0;
    int i;

    if ((size_t)(parser->end - parser->cursor) < 4u) {
        return -1;
    }
    for (i = 0; i < 4; ++i) {
        int digit = retk_json_hex_digit(parser->cursor[i]);

        if (digit < 0) {
            return -1;
        }
        value = (value << 4) | (uint32_t)digit;
    }
    parser->cursor += 4;
    *out = value;
    return 0;
}

static int retk_json_string_append(char **buf, size_t *len, size_t *cap,
                                   const char *bytes, size_t count)
{
    if (count > RETK_JSON_PARSE_MAX_STRING || *len > RETK_JSON_PARSE_MAX_STRING - count) {
        return -1;
    }
    if (*len + count + 1u > *cap) {
        size_t next = *cap == 0u ? 32u : *cap;
        char *grown;

        while (next < *len + count + 1u) {
            if (next > SIZE_MAX / 2u) {
                return -1;
            }
            next *= 2u;
        }
        grown = (char *)realloc(*buf, next);
        if (grown == NULL) {
            return -1;
        }
        *buf = grown;
        *cap = next;
    }
    memcpy(*buf + *len, bytes, count);
    *len += count;
    return 0;
}

static int retk_json_append_codepoint(char **buf, size_t *len, size_t *cap,
                                      uint32_t cp)
{
    char encoded[4];
    size_t count;

    if (cp < 0x80u) {
        encoded[0] = (char)cp;
        count = 1u;
    } else if (cp < 0x800u) {
        encoded[0] = (char)(0xC0u | (cp >> 6));
        encoded[1] = (char)(0x80u | (cp & 0x3Fu));
        count = 2u;
    } else if (cp < 0x10000u) {
        encoded[0] = (char)(0xE0u | (cp >> 12));
        encoded[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        encoded[2] = (char)(0x80u | (cp & 0x3Fu));
        count = 3u;
    } else if (cp < 0x110000u) {
        encoded[0] = (char)(0xF0u | (cp >> 18));
        encoded[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        encoded[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        encoded[3] = (char)(0x80u | (cp & 0x3Fu));
        count = 4u;
    } else {
        return -1;
    }
    return retk_json_string_append(buf, len, cap, encoded, count);
}

static retk_status_t retk_json_parse_string(retk_json_parser_t *parser,
                                            char **out, size_t *out_len)
{
    char *buf = NULL;
    size_t len = 0;
    size_t cap = 0;

    *out = NULL;
    *out_len = 0;
    if (parser->cursor >= parser->end || *parser->cursor != '"') {
        return retk_json_fail(parser, "expected a string");
    }
    parser->cursor++;

    for (;;) {
        char c;

        if (parser->cursor >= parser->end) {
            free(buf);
            return retk_json_fail(parser, "unterminated string");
        }
        c = *parser->cursor++;
        if (c == '"') {
            break;
        }
        if ((unsigned char)c < 0x20u) {
            free(buf);
            return retk_json_fail(parser, "raw control character in string");
        }
        if (c != '\\') {
            if (retk_json_string_append(&buf, &len, &cap, &c, 1u) != 0) {
                free(buf);
                retk_error_set(RETK_E_FORMAT,
                               "json: string exceeds the size limit");
                return RETK_E_FORMAT;
            }
            continue;
        }
        if (parser->cursor >= parser->end) {
            free(buf);
            return retk_json_fail(parser, "unterminated escape");
        }
        c = *parser->cursor++;
        switch (c) {
        case '"':
        case '\\':
        case '/':
            if (retk_json_string_append(&buf, &len, &cap, &c, 1u) != 0) {
                goto too_large;
            }
            break;
        case 'b':
            if (retk_json_string_append(&buf, &len, &cap, "\b", 1u) != 0) {
                goto too_large;
            }
            break;
        case 'f':
            if (retk_json_string_append(&buf, &len, &cap, "\f", 1u) != 0) {
                goto too_large;
            }
            break;
        case 'n':
            if (retk_json_string_append(&buf, &len, &cap, "\n", 1u) != 0) {
                goto too_large;
            }
            break;
        case 'r':
            if (retk_json_string_append(&buf, &len, &cap, "\r", 1u) != 0) {
                goto too_large;
            }
            break;
        case 't':
            if (retk_json_string_append(&buf, &len, &cap, "\t", 1u) != 0) {
                goto too_large;
            }
            break;
        case 'u': {
            uint32_t cp;

            if (retk_json_parse_hex4(parser, &cp) != 0) {
                free(buf);
                return retk_json_fail(parser, "invalid \\u escape");
            }
            if (cp >= 0xD800u && cp <= 0xDBFFu) {
                uint32_t low;

                if ((size_t)(parser->end - parser->cursor) < 6u ||
                    parser->cursor[0] != '\\' || parser->cursor[1] != 'u') {
                    free(buf);
                    return retk_json_fail(parser, "missing low surrogate");
                }
                parser->cursor += 2;
                if (retk_json_parse_hex4(parser, &low) != 0 ||
                    low < 0xDC00u || low > 0xDFFFu) {
                    free(buf);
                    return retk_json_fail(parser, "invalid low surrogate");
                }
                cp = 0x10000u + ((cp - 0xD800u) << 10) +
                     (low - 0xDC00u);
            } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                free(buf);
                return retk_json_fail(parser, "lone low surrogate");
            }
            if (retk_json_append_codepoint(&buf, &len, &cap, cp) != 0) {
                goto too_large;
            }
            break;
        }
        default:
            free(buf);
            return retk_json_fail(parser, "invalid escape");
        }
    }

    if (buf == NULL) {
        buf = (char *)malloc(1u);
        if (buf == NULL) {
            retk_error_set(RETK_E_OUT_OF_MEMORY, "json: string allocation failed");
            return RETK_E_OUT_OF_MEMORY;
        }
    }
    buf[len] = '\0';
    *out = buf;
    *out_len = len;
    return RETK_OK;

too_large:
    free(buf);
    retk_error_set(RETK_E_FORMAT, "json: string exceeds the size limit");
    return RETK_E_FORMAT;
}

static retk_status_t retk_json_parse_number(retk_json_parser_t *parser,
                                            retk_json_value_t **out)
{
    const char *start = parser->cursor;
    int is_int = 1;
    char token[RETK_JSON_NUMBER_MAX];
    size_t length;
    retk_json_value_t *value;

    if (parser->cursor < parser->end && *parser->cursor == '-') {
        parser->cursor++;
    }
    if (parser->cursor >= parser->end || *parser->cursor < '0' ||
        *parser->cursor > '9') {
        return retk_json_fail(parser, "expected a number");
    }
    if (*parser->cursor == '0' && parser->cursor + 1 < parser->end &&
        parser->cursor[1] >= '0' && parser->cursor[1] <= '9') {
        return retk_json_fail(parser, "leading zeros are not allowed");
    }
    while (parser->cursor < parser->end && *parser->cursor >= '0' &&
           *parser->cursor <= '9') {
        parser->cursor++;
    }
    if (parser->cursor < parser->end && *parser->cursor == '.') {
        is_int = 0;
        parser->cursor++;
        if (parser->cursor >= parser->end || *parser->cursor < '0' ||
            *parser->cursor > '9') {
            return retk_json_fail(parser, "expected digits after the decimal point");
        }
        while (parser->cursor < parser->end && *parser->cursor >= '0' &&
               *parser->cursor <= '9') {
            parser->cursor++;
        }
    }
    if (parser->cursor < parser->end &&
        (*parser->cursor == 'e' || *parser->cursor == 'E')) {
        is_int = 0;
        parser->cursor++;
        if (parser->cursor < parser->end &&
            (*parser->cursor == '+' || *parser->cursor == '-')) {
            parser->cursor++;
        }
        if (parser->cursor >= parser->end || *parser->cursor < '0' ||
            *parser->cursor > '9') {
            return retk_json_fail(parser, "expected exponent digits");
        }
        while (parser->cursor < parser->end && *parser->cursor >= '0' &&
               *parser->cursor <= '9') {
            parser->cursor++;
        }
    }

    length = (size_t)(parser->cursor - start);
    if (length == 0u || length >= sizeof(token)) {
        return retk_json_fail(parser, "number literal is too long");
    }
    memcpy(token, start, length);
    token[length] = '\0';

    value = retk_json_alloc(RETK_JSON_NUMBER);
    if (value == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    errno = 0;
    if (is_int) {
        long long parsed = strtoll(token, NULL, 10);

        if (errno == ERANGE) {
            retk_json_free(value);
            return retk_json_fail(parser, "integer literal out of range");
        }
        value->as.number.is_int = 1;
        value->as.number.integer = (int64_t)parsed;
    } else {
        double parsed = strtod(token, NULL);

        if (errno == ERANGE || parsed != parsed) {
            retk_json_free(value);
            return retk_json_fail(parser, "number literal out of range");
        }
        value->as.number.is_int = 0;
        value->as.number.real = parsed;
    }
    *out = value;
    return RETK_OK;
}

static retk_status_t retk_json_parse_literal(retk_json_parser_t *parser,
                                             const char *literal,
                                             retk_json_type_t type,
                                             retk_json_value_t **out)
{
    size_t length = strlen(literal);
    retk_json_value_t *value;

    if ((size_t)(parser->end - parser->cursor) < length ||
        memcmp(parser->cursor, literal, length) != 0) {
        return retk_json_fail(parser, "invalid literal");
    }
    parser->cursor += length;
    value = retk_json_alloc(type);
    if (value == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    if (type == RETK_JSON_BOOL) {
        value->as.boolean = literal[0] == 't';
    }
    *out = value;
    return RETK_OK;
}

static retk_status_t retk_json_parse_array(retk_json_parser_t *parser,
                                           retk_json_value_t **out)
{
    retk_json_value_t *array;

    if (++parser->depth > RETK_JSON_PARSE_MAX_DEPTH) {
        return retk_json_fail(parser, "array nesting is too deep");
    }
    if (++parser->values > RETK_JSON_PARSE_MAX_VALUES) {
        return retk_json_fail(parser, "too many values");
    }
    array = retk_json_alloc(RETK_JSON_ARRAY);
    if (array == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    parser->cursor++; /* '[' */
    retk_json_skip_ws(parser);
    if (parser->cursor < parser->end && *parser->cursor == ']') {
        parser->cursor++;
        parser->depth--;
        *out = array;
        return RETK_OK;
    }
    for (;;) {
        retk_json_value_t *item = NULL;
        retk_status_t status = retk_json_parse_value(parser, &item);

        if (status != RETK_OK) {
            retk_json_free(array);
            return status;
        }
        status = retk_json_array_push(array, item);
        if (status != RETK_OK) {
            retk_json_free(array);
            return status;
        }
        retk_json_skip_ws(parser);
        if (parser->cursor >= parser->end) {
            retk_json_free(array);
            return retk_json_fail(parser, "unterminated array");
        }
        if (*parser->cursor == ',') {
            parser->cursor++;
            retk_json_skip_ws(parser);
            continue;
        }
        if (*parser->cursor == ']') {
            parser->cursor++;
            parser->depth--;
            *out = array;
            return RETK_OK;
        }
        retk_json_free(array);
        return retk_json_fail(parser, "expected ',' or ']'");
    }
}

static retk_status_t retk_json_parse_object(retk_json_parser_t *parser,
                                            retk_json_value_t **out)
{
    retk_json_value_t *object;

    if (++parser->depth > RETK_JSON_PARSE_MAX_DEPTH) {
        return retk_json_fail(parser, "object nesting is too deep");
    }
    if (++parser->values > RETK_JSON_PARSE_MAX_VALUES) {
        return retk_json_fail(parser, "too many values");
    }
    object = retk_json_alloc(RETK_JSON_OBJECT);
    if (object == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    parser->cursor++; /* '{' */
    retk_json_skip_ws(parser);
    if (parser->cursor < parser->end && *parser->cursor == '}') {
        parser->cursor++;
        parser->depth--;
        *out = object;
        return RETK_OK;
    }
    for (;;) {
        char *key = NULL;
        size_t key_len = 0;
        retk_json_value_t *member = NULL;
        retk_status_t status;

        retk_json_skip_ws(parser);
        status = retk_json_parse_string(parser, &key, &key_len);
        if (status != RETK_OK) {
            retk_json_free(object);
            return status;
        }
        (void)key_len;
        retk_json_skip_ws(parser);
        if (parser->cursor >= parser->end || *parser->cursor != ':') {
            free(key);
            retk_json_free(object);
            return retk_json_fail(parser, "expected ':'");
        }
        parser->cursor++;
        status = retk_json_parse_value(parser, &member);
        if (status != RETK_OK) {
            free(key);
            retk_json_free(object);
            return status;
        }
        if (retk_json_get_member(object, key) != NULL) {
            free(key);
            retk_json_free(member);
            retk_json_free(object);
            return retk_json_fail(parser, "duplicate object key");
        }
        status = retk_json_object_set(object, key, member);
        free(key);
        if (status != RETK_OK) {
            retk_json_free(object);
            return status;
        }
        retk_json_skip_ws(parser);
        if (parser->cursor >= parser->end) {
            retk_json_free(object);
            return retk_json_fail(parser, "unterminated object");
        }
        if (*parser->cursor == ',') {
            parser->cursor++;
            continue;
        }
        if (*parser->cursor == '}') {
            parser->cursor++;
            parser->depth--;
            *out = object;
            return RETK_OK;
        }
        retk_json_free(object);
        return retk_json_fail(parser, "expected ',' or '}'");
    }
}

static retk_status_t retk_json_parse_value(retk_json_parser_t *parser,
                                           retk_json_value_t **out)
{
    char c;

    *out = NULL;
    retk_json_skip_ws(parser);
    if (parser->cursor >= parser->end) {
        return retk_json_fail(parser, "unexpected end of input");
    }
    c = *parser->cursor;
    switch (c) {
    case '{':
        return retk_json_parse_object(parser, out);
    case '[':
        return retk_json_parse_array(parser, out);
    case '"': {
        char *text = NULL;
        size_t len = 0;
        retk_json_value_t *value;
        retk_status_t status =
            retk_json_parse_string(parser, &text, &len);

        if (status != RETK_OK) {
            return status;
        }
        value = retk_json_alloc(RETK_JSON_STRING);
        if (value == NULL) {
            free(text);
            return RETK_E_OUT_OF_MEMORY;
        }
        value->as.string.text = text;
        value->as.string.len = len;
        *out = value;
        return RETK_OK;
    }
    case 't':
        return retk_json_parse_literal(parser, "true", RETK_JSON_BOOL, out);
    case 'f':
        return retk_json_parse_literal(parser, "false", RETK_JSON_BOOL, out);
    case 'n':
        return retk_json_parse_literal(parser, "null", RETK_JSON_NULL, out);
    default:
        if (c == '-' || (c >= '0' && c <= '9')) {
            return retk_json_parse_number(parser, out);
        }
        return retk_json_fail(parser, "unexpected token");
    }
}

retk_status_t retk_json_parse(const char *text, size_t len,
                              retk_json_value_t **out)
{
    retk_json_parser_t parser;
    retk_status_t status;

    if (out == NULL || (text == NULL && len != 0u)) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    parser.begin = text;
    parser.cursor = text;
    parser.end = text + len;
    parser.depth = 0;
    parser.values = 0;

    if (len >= 3u && (unsigned char)text[0] == 0xEFu &&
        (unsigned char)text[1] == 0xBBu && (unsigned char)text[2] == 0xBFu) {
        parser.cursor += 3;
    }
    status = retk_json_parse_value(&parser, out);
    if (status != RETK_OK) {
        return status;
    }
    retk_json_skip_ws(&parser);
    if (parser.cursor != parser.end) {
        retk_json_free(*out);
        *out = NULL;
        return retk_json_fail(&parser, "trailing data after the document");
    }
    return RETK_OK;
}

/* ------------------------------------------------------------- accessors */

retk_json_type_t retk_json_value_type(const retk_json_value_t *value)
{
    return value == NULL ? RETK_JSON_NULL : value->type;
}

const retk_json_value_t *retk_json_get_member(const retk_json_value_t *object,
                                              const char *key)
{
    const retk_json_member_t *member;

    if (object == NULL || key == NULL || object->type != RETK_JSON_OBJECT) {
        return NULL;
    }
    for (member = object->as.object.head; member != NULL;
         member = member->next) {
        if (strcmp(member->key, key) == 0) {
            return member->value;
        }
    }
    return NULL;
}

retk_json_value_t *retk_json_get_member_mut(retk_json_value_t *object,
                                            const char *key)
{
    retk_json_member_t *member;

    if (object == NULL || key == NULL || object->type != RETK_JSON_OBJECT) {
        return NULL;
    }
    for (member = object->as.object.head; member != NULL;
         member = member->next) {
        if (strcmp(member->key, key) == 0) {
            return member->value;
        }
    }
    return NULL;
}

const char *retk_json_member_string(const retk_json_value_t *object,
                                    const char *key)
{
    return retk_json_value_string(retk_json_get_member(object, key));
}

int retk_json_member_int(const retk_json_value_t *object, const char *key,
                         int64_t *out)
{
    return retk_json_value_int(retk_json_get_member(object, key), out);
}

int retk_json_member_bool(const retk_json_value_t *object, const char *key,
                          int *out)
{
    return retk_json_value_bool(retk_json_get_member(object, key), out);
}

const char *retk_json_value_string(const retk_json_value_t *value)
{
    if (value == NULL || value->type != RETK_JSON_STRING) {
        return NULL;
    }
    return value->as.string.text;
}

int retk_json_value_int(const retk_json_value_t *value, int64_t *out)
{
    if (value == NULL || out == NULL) {
        return -1;
    }
    if (value->type != RETK_JSON_NUMBER) {
        return -1;
    }
    if (value->as.number.is_int) {
        *out = value->as.number.integer;
        return 0;
    }
    {
        double real = value->as.number.real;

        if (real < -9.22e18 || real > 9.22e18) {
            return -1;
        }
        if (real != (double)(int64_t)real) {
            return -1;
        }
        *out = (int64_t)real;
    }
    return 0;
}

int retk_json_value_bool(const retk_json_value_t *value, int *out)
{
    if (value == NULL || out == NULL || value->type != RETK_JSON_BOOL) {
        return -1;
    }
    *out = value->as.boolean;
    return 0;
}

size_t retk_json_value_count(const retk_json_value_t *value)
{
    if (value == NULL) {
        return 0u;
    }
    if (value->type == RETK_JSON_ARRAY) {
        return value->as.array.count;
    }
    if (value->type == RETK_JSON_OBJECT) {
        size_t count = 0u;
        const retk_json_member_t *member;

        for (member = value->as.object.head; member != NULL;
             member = member->next) {
            count++;
        }
        return count;
    }
    return 0u;
}

const retk_json_value_t *retk_json_value_at(const retk_json_value_t *value,
                                            size_t index)
{
    if (value == NULL || value->type != RETK_JSON_ARRAY ||
        index >= value->as.array.count) {
        return NULL;
    }
    return value->as.array.items[index];
}

size_t retk_json_object_count(const retk_json_value_t *object)
{
    return retk_json_value_count(object);
}

const char *retk_json_object_key_at(const retk_json_value_t *object,
                                    size_t index)
{
    const retk_json_member_t *member;
    size_t current = 0u;

    if (object == NULL || object->type != RETK_JSON_OBJECT) {
        return NULL;
    }
    for (member = object->as.object.head; member != NULL;
         member = member->next, ++current) {
        if (current == index) {
            return member->key;
        }
    }
    return NULL;
}

const retk_json_value_t *retk_json_object_value_at(
    const retk_json_value_t *object, size_t index)
{
    const retk_json_member_t *member;
    size_t current = 0u;

    if (object == NULL || object->type != RETK_JSON_OBJECT) {
        return NULL;
    }
    for (member = object->as.object.head; member != NULL;
         member = member->next, ++current) {
        if (current == index) {
            return member->value;
        }
    }
    return NULL;
}

/* -------------------------------------------------------------- mutation */

retk_json_value_t *retk_json_new_object(void)
{
    return retk_json_alloc(RETK_JSON_OBJECT);
}

retk_json_value_t *retk_json_new_array(void)
{
    return retk_json_alloc(RETK_JSON_ARRAY);
}

retk_json_value_t *retk_json_new_string(const char *text)
{
    retk_json_value_t *value;
    size_t length;
    char *copy;

    if (text == NULL) {
        return NULL;
    }
    length = strlen(text);
    if (length > RETK_JSON_PARSE_MAX_STRING) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "json: string exceeds the size limit");
        return NULL;
    }
    copy = (char *)malloc(length + 1u);
    if (copy == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "json: string allocation failed");
        return NULL;
    }
    memcpy(copy, text, length + 1u);
    value = retk_json_alloc(RETK_JSON_STRING);
    if (value == NULL) {
        free(copy);
        return NULL;
    }
    value->as.string.text = copy;
    value->as.string.len = length;
    return value;
}

retk_json_value_t *retk_json_new_int(int64_t number)
{
    retk_json_value_t *value = retk_json_alloc(RETK_JSON_NUMBER);

    if (value != NULL) {
        value->as.number.is_int = 1;
        value->as.number.integer = number;
    }
    return value;
}

retk_json_value_t *retk_json_new_bool(int flag)
{
    retk_json_value_t *value = retk_json_alloc(RETK_JSON_BOOL);

    if (value != NULL) {
        value->as.boolean = flag != 0;
    }
    return value;
}

static int retk_json_key_valid(const char *key)
{
    return key != NULL && key[0] != '\0' &&
           strlen(key) <= RETK_JSON_PARSE_MAX_STRING;
}

retk_status_t retk_json_object_set(retk_json_value_t *object, const char *key,
                                   retk_json_value_t *value)
{
    retk_json_member_t *member;

    if (object == NULL || value == NULL || !retk_json_key_valid(key) ||
        object->type != RETK_JSON_OBJECT) {
        retk_json_free(value);
        retk_error_set(RETK_E_INVALID_ARGUMENT, "json: invalid object set");
        return RETK_E_INVALID_ARGUMENT;
    }
    for (member = object->as.object.head; member != NULL;
         member = member->next) {
        if (strcmp(member->key, key) == 0) {
            retk_json_free(member->value);
            member->value = value;
            return RETK_OK;
        }
    }
    member = (retk_json_member_t *)calloc(1u, sizeof(*member));
    if (member == NULL) {
        retk_json_free(value);
        retk_error_set(RETK_E_OUT_OF_MEMORY,
                       "json: object member allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }
    member->key = (char *)malloc(strlen(key) + 1u);
    if (member->key == NULL) {
        free(member);
        retk_json_free(value);
        retk_error_set(RETK_E_OUT_OF_MEMORY,
                       "json: object key allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }
    memcpy(member->key, key, strlen(key) + 1u);
    member->value = value;
    if (object->as.object.tail == NULL) {
        object->as.object.head = member;
    } else {
        object->as.object.tail->next = member;
    }
    object->as.object.tail = member;
    return RETK_OK;
}

retk_status_t retk_json_array_push(retk_json_value_t *array,
                                   retk_json_value_t *value)
{
    if (array == NULL || value == NULL || array->type != RETK_JSON_ARRAY) {
        retk_json_free(value);
        retk_error_set(RETK_E_INVALID_ARGUMENT, "json: invalid array push");
        return RETK_E_INVALID_ARGUMENT;
    }
    if (array->as.array.count >= RETK_JSON_PARSE_MAX_VALUES) {
        retk_json_free(value);
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "json: array exceeds the element limit");
        return RETK_E_INVALID_ARGUMENT;
    }
    if (array->as.array.count == array->as.array.cap) {
        size_t next = array->as.array.cap == 0u ? 8u : array->as.array.cap * 2u;
        retk_json_value_t **items;

        if (next > RETK_JSON_PARSE_MAX_VALUES) {
            next = RETK_JSON_PARSE_MAX_VALUES;
        }
        items = (retk_json_value_t **)realloc(
            array->as.array.items, next * sizeof(*items));
        if (items == NULL) {
            retk_json_free(value);
            retk_error_set(RETK_E_OUT_OF_MEMORY,
                           "json: array allocation failed");
            return RETK_E_OUT_OF_MEMORY;
        }
        array->as.array.items = items;
        array->as.array.cap = next;
    }
    array->as.array.items[array->as.array.count++] = value;
    return RETK_OK;
}

retk_status_t retk_json_array_set(retk_json_value_t *array, size_t index,
                                  retk_json_value_t *value)
{
    if (array == NULL || value == NULL || array->type != RETK_JSON_ARRAY ||
        index >= array->as.array.count) {
        retk_json_free(value);
        retk_error_set(RETK_E_INVALID_ARGUMENT, "json: invalid array set");
        return RETK_E_INVALID_ARGUMENT;
    }
    retk_json_free(array->as.array.items[index]);
    array->as.array.items[index] = value;
    return RETK_OK;
}

retk_status_t retk_json_object_set_path(retk_json_value_t *root,
                                        const char *const *path,
                                        size_t depth,
                                        retk_json_value_t *value)
{
    retk_json_value_t *current = root;
    size_t index;

    if (root == NULL || value == NULL || path == NULL || depth == 0u ||
        depth > RETK_JSON_PATH_MAX || root->type != RETK_JSON_OBJECT) {
        retk_json_free(value);
        retk_error_set(RETK_E_INVALID_ARGUMENT, "json: invalid object path");
        return RETK_E_INVALID_ARGUMENT;
    }
    for (index = 0u; index < depth; ++index) {
        const char *key = path[index];
        retk_status_t status;

        if (!retk_json_key_valid(key)) {
            retk_json_free(value);
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "json: invalid object path component");
            return RETK_E_INVALID_ARGUMENT;
        }
        if (index + 1u == depth) {
            return retk_json_object_set(current, key, value);
        }
        {
            retk_json_value_t *next =
                retk_json_get_member_mut(current, key);

            if (next == NULL || next->type != RETK_JSON_OBJECT) {
                retk_json_value_t *fresh = retk_json_new_object();

                if (fresh == NULL) {
                    retk_json_free(value);
                    return RETK_E_OUT_OF_MEMORY;
                }
                status = retk_json_object_set(current, key, fresh);
                if (status != RETK_OK) {
                    retk_json_free(value);
                    return status;
                }
                next = fresh;
            }
            current = next;
        }
    }
    retk_json_free(value);
    retk_error_set(RETK_E_INTERNAL, "json: object path was not applied");
    return RETK_E_INTERNAL;
}

/* ------------------------------------------------------------ serializer */

typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
    int    failed;
} retk_json_sbuf_t;

static int retk_json_sb_reserve(retk_json_sbuf_t *sb, size_t extra)
{
    size_t needed;

    if (sb->failed) {
        return -1;
    }
    if (extra > SIZE_MAX - sb->len - 1u) {
        sb->failed = 1;
        return -1;
    }
    needed = sb->len + extra + 1u;
    if (needed > sb->cap) {
        size_t next = sb->cap == 0u ? 256u : sb->cap;
        char *grown;

        while (next < needed) {
            if (next > SIZE_MAX / 2u) {
                sb->failed = 1;
                return -1;
            }
            next *= 2u;
        }
        grown = (char *)realloc(sb->buf, next);
        if (grown == NULL) {
            sb->failed = 1;
            return -1;
        }
        sb->buf = grown;
        sb->cap = next;
    }
    return 0;
}

static int retk_json_sb_put(retk_json_sbuf_t *sb, const char *bytes,
                            size_t count)
{
    if (retk_json_sb_reserve(sb, count) != 0) {
        return -1;
    }
    memcpy(sb->buf + sb->len, bytes, count);
    sb->len += count;
    return 0;
}

static int retk_json_sb_putc(retk_json_sbuf_t *sb, char c)
{
    return retk_json_sb_put(sb, &c, 1u);
}

static int retk_json_sb_indent(retk_json_sbuf_t *sb, int indent,
                               unsigned depth)
{
    int spaces = indent * (int)depth;
    int i;

    for (i = 0; i < spaces; ++i) {
        if (retk_json_sb_putc(sb, ' ') != 0) {
            return -1;
        }
    }
    return 0;
}

static int retk_json_sb_escape(retk_json_sbuf_t *sb, const char *text,
                               size_t length)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    if (retk_json_sb_putc(sb, '"') != 0) {
        return -1;
    }
    for (i = 0u; i < length; ++i) {
        unsigned char c = (unsigned char)text[i];

        switch (c) {
        case '"':
            if (retk_json_sb_put(sb, "\\\"", 2u) != 0) {
                return -1;
            }
            break;
        case '\\':
            if (retk_json_sb_put(sb, "\\\\", 2u) != 0) {
                return -1;
            }
            break;
        case '\n':
            if (retk_json_sb_put(sb, "\\n", 2u) != 0) {
                return -1;
            }
            break;
        case '\r':
            if (retk_json_sb_put(sb, "\\r", 2u) != 0) {
                return -1;
            }
            break;
        case '\t':
            if (retk_json_sb_put(sb, "\\t", 2u) != 0) {
                return -1;
            }
            break;
        case '\b':
            if (retk_json_sb_put(sb, "\\b", 2u) != 0) {
                return -1;
            }
            break;
        case '\f':
            if (retk_json_sb_put(sb, "\\f", 2u) != 0) {
                return -1;
            }
            break;
        default:
            if (c < 0x20u) {
                char escape[6] = { '\\', 'u', '0', '0', 0, 0 };

                escape[4] = hex[(c >> 4) & 0x0Fu];
                escape[5] = hex[c & 0x0Fu];
                if (retk_json_sb_put(sb, escape, 6u) != 0) {
                    return -1;
                }
            } else if (retk_json_sb_putc(sb, (char)c) != 0) {
                return -1;
            }
            break;
        }
    }
    return retk_json_sb_putc(sb, '"');
}

static int retk_json_emit_value(retk_json_sbuf_t *sb,
                                const retk_json_value_t *value,
                                int indent, unsigned depth)
{
    char number[64];

    if (value == NULL) {
        return retk_json_sb_put(sb, "null", 4u);
    }
    switch (value->type) {
    case RETK_JSON_NULL:
        return retk_json_sb_put(sb, "null", 4u);
    case RETK_JSON_BOOL:
        return retk_json_sb_put(sb, value->as.boolean ? "true" : "false",
                                value->as.boolean ? 4u : 5u);
    case RETK_JSON_NUMBER:
        if (value->as.number.is_int) {
            int length = snprintf(number, sizeof(number), "%lld",
                                  (long long)value->as.number.integer);

            if (length <= 0) {
                return -1;
            }
            return retk_json_sb_put(sb, number, (size_t)length);
        }
        {
            double real = value->as.number.real;

            if (real != real || real > 1.7976931348623157e308 ||
                real < -1.7976931348623157e308) {
                return retk_json_sb_put(sb, "null", 4u);
            }
            {
                int length =
                    snprintf(number, sizeof(number), "%.17g", real);

                if (length <= 0) {
                    return -1;
                }
                return retk_json_sb_put(sb, number, (size_t)length);
            }
        }
    case RETK_JSON_STRING:
        return retk_json_sb_escape(sb, value->as.string.text,
                                   value->as.string.len);
    case RETK_JSON_ARRAY: {
        const size_t count = value->as.array.count;
        size_t i;

        if (retk_json_sb_putc(sb, '[') != 0) {
            return -1;
        }
        for (i = 0u; i < count; ++i) {
            if (i > 0u && retk_json_sb_putc(sb, ',') != 0) {
                return -1;
            }
            if (indent >= 0) {
                if (retk_json_sb_putc(sb, '\n') != 0 ||
                    retk_json_sb_indent(sb, indent, depth + 1u) != 0) {
                    return -1;
                }
            }
            if (retk_json_emit_value(sb, value->as.array.items[i], indent,
                                     depth + 1u) != 0) {
                return -1;
            }
        }
        if (count > 0u && indent >= 0) {
            if (retk_json_sb_putc(sb, '\n') != 0 ||
                retk_json_sb_indent(sb, indent, depth) != 0) {
                return -1;
            }
        }
        return retk_json_sb_putc(sb, ']');
    }
    case RETK_JSON_OBJECT: {
        const retk_json_member_t *member;
        int first = 1;

        if (retk_json_sb_putc(sb, '{') != 0) {
            return -1;
        }
        for (member = value->as.object.head; member != NULL;
             member = member->next) {
            if (!first && retk_json_sb_putc(sb, ',') != 0) {
                return -1;
            }
            if (indent >= 0) {
                if (retk_json_sb_putc(sb, '\n') != 0 ||
                    retk_json_sb_indent(sb, indent, depth + 1u) != 0) {
                    return -1;
                }
            }
            if (retk_json_sb_escape(sb, member->key,
                                    strlen(member->key)) != 0 ||
                retk_json_sb_putc(sb, ':') != 0) {
                return -1;
            }
            if (indent >= 0 && retk_json_sb_putc(sb, ' ') != 0) {
                return -1;
            }
            if (retk_json_emit_value(sb, member->value, indent,
                                     depth + 1u) != 0) {
                return -1;
            }
            first = 0;
        }
        if (!first && indent >= 0) {
            if (retk_json_sb_putc(sb, '\n') != 0 ||
                retk_json_sb_indent(sb, indent, depth) != 0) {
                return -1;
            }
        }
        return retk_json_sb_putc(sb, '}');
    }
    default:
        return -1;
    }
}

retk_status_t retk_json_serialize(const retk_json_value_t *value, int indent,
                                  char **out, size_t *out_len)
{
    retk_json_sbuf_t sb;

    if (out == NULL || out_len == NULL || value == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0u;
    if (indent < 0) {
        indent = -1;
    } else if (indent > 8) {
        indent = 8;
    }
    memset(&sb, 0, sizeof(sb));
    if (retk_json_emit_value(&sb, value, indent, 0u) != 0 ||
        retk_json_sb_reserve(&sb, 0u) != 0) {
        free(sb.buf);
        retk_error_set(RETK_E_OUT_OF_MEMORY,
                       "json: serialization allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }
    sb.buf[sb.len] = '\0';
    *out = sb.buf;
    *out_len = sb.len;
    return RETK_OK;
}
