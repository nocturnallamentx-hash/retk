/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "core/internal.h"
#include "core/json_parse.h"
#include "core/json_writer.h"
#include "mcp/mcp.h"

#define RETK_MCP_BATCH_MAX (64u * 1024u * 1024u)

/* --------------------------------------------------------------- helpers */

static int object_has_key(const retk_json_value_t *object, const char *key)
{
    size_t count;
    size_t i;

    if (retk_json_value_type(object) != RETK_JSON_OBJECT) {
        return 0;
    }
    count = retk_json_object_count(object);
    for (i = 0u; i < count; ++i) {
        const char *candidate = retk_json_object_key_at(object, i);

        if (candidate != NULL && strcmp(candidate, key) == 0) {
            return 1;
        }
    }
    return 0;
}

static int put_id(retk_json_writer_t *writer, const retk_json_value_t *id)
{
    int64_t number;

    if (retk_json_key(writer, "id") != 0) {
        return -1;
    }
    if (id == NULL) {
        return retk_json_raw(writer, "null");
    }
    if (retk_json_value_type(id) == RETK_JSON_STRING) {
        return retk_json_string(writer, retk_json_value_string(id));
    }
    if (retk_json_value_type(id) == RETK_JSON_NUMBER &&
        retk_json_value_int(id, &number) == 0) {
        return retk_json_int64(writer, number);
    }
    return retk_json_raw(writer, "null");
}

static int begin_response(retk_json_writer_t *writer,
                          const retk_json_value_t *id)
{
    if (retk_json_begin_object(writer) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "jsonrpc") != 0 ||
        retk_json_string(writer, "2.0") != 0) {
        return -1;
    }
    return put_id(writer, id);
}

static int write_error(retk_json_writer_t *writer,
                       const retk_json_value_t *id, int code,
                       const char *message)
{
    if (begin_response(writer, id) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "error") != 0 ||
        retk_json_begin_object(writer) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "code") != 0 ||
        retk_json_int64(writer, code) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "message") != 0 ||
        retk_json_string(writer, message == NULL ? "error" : message) != 0) {
        return -1;
    }
    if (retk_json_end_object(writer) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    return retk_json_finish(writer);
}

static int protocol_known(const char *version)
{
    static const char *const known[] = {
        "2024-11-05",
        "2025-03-26",
        "2025-06-18",
        "2025-11-25"
    };
    size_t i;

    if (version == NULL) {
        return 0;
    }
    for (i = 0u; i < sizeof(known) / sizeof(known[0]); ++i) {
        if (strcmp(version, known[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int write_initialize(retk_json_writer_t *writer,
                            const retk_json_value_t *id,
                            const retk_json_value_t *params)
{
    const char *requested =
        retk_json_member_string(params, "protocolVersion");
    const char *version =
        protocol_known(requested) ? requested : RETK_MCP_PROTOCOL_LATEST;

    if (begin_response(writer, id) != 0 ||
        retk_json_key(writer, "result") != 0 ||
        retk_json_begin_object(writer) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "protocolVersion") != 0 ||
        retk_json_string(writer, version) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "capabilities") != 0 ||
        retk_json_begin_object(writer) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "tools") != 0 ||
        retk_json_begin_object(writer) != 0 ||
        retk_json_key(writer, "listChanged") != 0 ||
        retk_json_bool(writer, 0) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "resources") != 0 ||
        retk_json_begin_object(writer) != 0 ||
        retk_json_key(writer, "listChanged") != 0 ||
        retk_json_bool(writer, 0) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "prompts") != 0 ||
        retk_json_begin_object(writer) != 0 ||
        retk_json_key(writer, "listChanged") != 0 ||
        retk_json_bool(writer, 0) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "logging") != 0 ||
        retk_json_begin_object(writer) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    if (retk_json_end_object(writer) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "serverInfo") != 0 ||
        retk_json_begin_object(writer) != 0 ||
        retk_json_key(writer, "name") != 0 ||
        retk_json_string(writer, RETK_MCP_SERVER_NAME) != 0 ||
        retk_json_key(writer, "title") != 0 ||
        retk_json_string(writer, RETK_MCP_SERVER_TITLE) != 0 ||
        retk_json_key(writer, "version") != 0 ||
        retk_json_string(writer, retk_version_string()) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    if (retk_json_key(writer, "instructions") != 0 ||
        retk_json_string(
            writer,
            "RETK loads ELF and PE binaries without executing them and "
            "exposes sections, symbols, imports, strings, disassembly and "
            "the analysis agent. Paths are on the server host. Tools report "
            "an explicit error when this build lacks a subsystem.") != 0) {
        return -1;
    }
    if (retk_json_end_object(writer) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    return retk_json_finish(writer);
}

static int write_tools_list(retk_json_writer_t *writer,
                            const retk_json_value_t *id)
{
    size_t count = retk_mcp_tool_count();
    size_t i;

    if (begin_response(writer, id) != 0 ||
        retk_json_key(writer, "result") != 0 ||
        retk_json_begin_object(writer) != 0 ||
        retk_json_key(writer, "tools") != 0 ||
        retk_json_begin_array(writer) != 0) {
        return -1;
    }
    for (i = 0u; i < count; ++i) {
        const retk_mcp_tool_t *tool = retk_mcp_tool_at(i);

        if (retk_json_begin_object(writer) != 0 ||
            retk_json_key(writer, "name") != 0 ||
            retk_json_string(writer, tool->name) != 0 ||
            retk_json_key(writer, "title") != 0 ||
            retk_json_string(writer, tool->title) != 0 ||
            retk_json_key(writer, "description") != 0 ||
            retk_json_string(writer, tool->description) != 0 ||
            retk_json_key(writer, "inputSchema") != 0 ||
            retk_json_raw(writer, tool->input_schema) != 0 ||
            retk_json_end_object(writer) != 0) {
            return -1;
        }
    }
    if (retk_json_end_array(writer) != 0 ||
        retk_json_end_object(writer) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    return retk_json_finish(writer);
}

static int write_empty_collection(retk_json_writer_t *writer,
                                  const retk_json_value_t *id,
                                  const char *key)
{
    if (begin_response(writer, id) != 0 ||
        retk_json_key(writer, "result") != 0 ||
        retk_json_begin_object(writer) != 0 ||
        retk_json_key(writer, key) != 0 ||
        retk_json_begin_array(writer) != 0 ||
        retk_json_end_array(writer) != 0 ||
        retk_json_end_object(writer) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    return retk_json_finish(writer);
}

static int write_empty_result(retk_json_writer_t *writer,
                              const retk_json_value_t *id)
{
    if (begin_response(writer, id) != 0 ||
        retk_json_key(writer, "result") != 0 ||
        retk_json_begin_object(writer) != 0 ||
        retk_json_end_object(writer) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    return retk_json_finish(writer);
}

static int write_tool_result(retk_json_writer_t *writer,
                             const retk_json_value_t *id, const char *payload,
                             int is_error)
{
    if (begin_response(writer, id) != 0 ||
        retk_json_key(writer, "result") != 0 ||
        retk_json_begin_object(writer) != 0 ||
        retk_json_key(writer, "content") != 0 ||
        retk_json_begin_array(writer) != 0 ||
        retk_json_begin_object(writer) != 0 ||
        retk_json_key(writer, "type") != 0 ||
        retk_json_string(writer, "text") != 0 ||
        retk_json_key(writer, "text") != 0 ||
        retk_json_string(writer, payload) != 0 ||
        retk_json_end_object(writer) != 0 ||
        retk_json_end_array(writer) != 0) {
        return -1;
    }
    if (is_error != 0) {
        if (retk_json_key(writer, "isError") != 0 ||
            retk_json_bool(writer, 1) != 0) {
            return -1;
        }
    } else if (retk_json_key(writer, "structuredContent") != 0 ||
               retk_json_raw(writer, payload) != 0) {
        return -1;
    }
    if (retk_json_end_object(writer) != 0 ||
        retk_json_end_object(writer) != 0) {
        return -1;
    }
    return retk_json_finish(writer);
}

/* -------------------------------------------------------------- dispatch */

static retk_status_t handle_tool_call(retk_context_t *ctx,
                                      retk_json_writer_t *writer,
                                      const retk_json_value_t *id,
                                      const retk_json_value_t *params)
{
    const char *name = retk_json_member_string(params, "name");
    const retk_json_value_t *arguments =
        retk_json_get_member(params, "arguments");
    char *payload;
    size_t used = 0u;
    retk_status_t status;

    if (name == NULL || name[0] == '\0') {
        return write_error(writer, id, -32602,
                           "tools/call requires a tool name") == 0
                   ? RETK_OK
                   : RETK_E_INTERNAL;
    }
    if (arguments != NULL &&
        retk_json_value_type(arguments) != RETK_JSON_OBJECT &&
        retk_json_value_type(arguments) != RETK_JSON_NULL) {
        return write_error(writer, id, -32602,
                           "tool arguments must be an object") == 0
                   ? RETK_OK
                   : RETK_E_INTERNAL;
    }
    payload = (char *)malloc(RETK_MCP_TOOL_BUF);
    if (payload == NULL) {
        return write_error(writer, id, -32603,
                           "out of memory") == 0 ? RETK_OK
                                                 : RETK_E_INTERNAL;
    }
    status = retk_mcp_call_tool(ctx, name, arguments, payload,
                                RETK_MCP_TOOL_BUF, &used);
    if (status == RETK_E_NOT_FOUND) {
        free(payload);
        return write_error(writer, id, -32602, "unknown tool") == 0
                   ? RETK_OK
                   : RETK_E_INTERNAL;
    }
    if (status != RETK_OK) {
        const retk_error_t *error = retk_last_error();
        const char *message =
            (error != NULL && error->message[0] != '\0')
                ? error->message
                : retk_status_string(status);
        int written = write_tool_result(writer, id, message, 1);

        free(payload);
        return written == 0 ? RETK_OK : RETK_E_INTERNAL;
    }
    if (used > RETK_MCP_TOOL_BUF) {
        free(payload);
        return write_error(writer, id, -32603, "tool payload overflow") == 0
                   ? RETK_OK
                   : RETK_E_INTERNAL;
    }
    payload[used] = '\0';
    {
        int written = write_tool_result(writer, id, payload, 0);

        free(payload);
        return written == 0 ? RETK_OK : RETK_E_INTERNAL;
    }
}

static retk_status_t handle_value(retk_context_t *ctx,
                                  const retk_json_value_t *value, char **out)
{
    char *buffer;
    retk_json_writer_t writer;
    const char *method;
    const retk_json_value_t *id;
    const retk_json_value_t *params;
    int has_id;
    int written = 0;
    retk_status_t result = RETK_OK;

    *out = NULL;
    buffer = (char *)malloc(RETK_MCP_RESPONSE_MAX);
    if (buffer == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY,
                       "mcp: response allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }
    retk_json_init(&writer, buffer, RETK_MCP_RESPONSE_MAX);

    if (retk_json_value_type(value) != RETK_JSON_OBJECT) {
        written = write_error(&writer, NULL, -32600, "invalid request");
        goto done;
    }
    method = retk_json_member_string(value, "method");
    params = retk_json_get_member(value, "params");
    id = retk_json_get_member(value, "id");
    has_id = object_has_key(value, "id");
    if (method == NULL || method[0] == '\0') {
        written = write_error(&writer, id, -32600, "missing method");
        goto done;
    }
    if (!has_id) {
        /* Notifications are acknowledged by silence. */
        free(buffer);
        return RETK_OK;
    }

    if (strcmp(method, "initialize") == 0) {
        written = write_initialize(&writer, id, params);
    } else if (strcmp(method, "ping") == 0) {
        written = write_empty_result(&writer, id);
    } else if (strcmp(method, "tools/list") == 0) {
        written = write_tools_list(&writer, id);
    } else if (strcmp(method, "tools/call") == 0) {
        result = handle_tool_call(ctx, &writer, id, params);
        written = buffer[0] != '\0' ? 0 : -1;
    } else if (strcmp(method, "resources/list") == 0) {
        written = write_empty_collection(&writer, id, "resources");
    } else if (strcmp(method, "resources/templates/list") == 0) {
        written = write_empty_collection(&writer, id, "resourceTemplates");
    } else if (strcmp(method, "prompts/list") == 0) {
        written = write_empty_collection(&writer, id, "prompts");
    } else if (strcmp(method, "logging/setLevel") == 0) {
        written = write_empty_result(&writer, id);
    } else {
        written = write_error(&writer, id, -32601, "method not found");
    }

done:
    if (result != RETK_OK) {
        /* handle_tool_call could not even fit an error response. */
        free(buffer);
        return result;
    }
    if (written != 0) {
        /* Last resort: a compact error that cannot overflow. */
        retk_json_init(&writer, buffer, RETK_MCP_RESPONSE_MAX);
        if (write_error(&writer, NULL, -32603, "response overflow") != 0) {
            free(buffer);
            retk_error_set(RETK_E_INTERNAL, "mcp: response overflow");
            return RETK_E_INTERNAL;
        }
    }
    *out = buffer;
    return RETK_OK;
}

retk_status_t retk_mcp_handle_message(retk_context_t *ctx, const char *message,
                                      size_t len, char **out)
{
    retk_json_value_t *root = NULL;
    retk_status_t status;

    if (out == NULL || (message == NULL && len != 0u)) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    status = retk_json_parse(message, len, &root);
    if (status != RETK_OK) {
        char *buffer = (char *)malloc(256u);
        retk_json_writer_t writer;

        if (buffer == NULL) {
            return RETK_E_OUT_OF_MEMORY;
        }
        retk_json_init(&writer, buffer, 256u);
        if (write_error(&writer, NULL, -32700, "parse error") != 0) {
            free(buffer);
            return RETK_E_INTERNAL;
        }
        *out = buffer;
        return RETK_OK;
    }

    if (retk_json_value_type(root) == RETK_JSON_ARRAY) {
        size_t count = retk_json_value_count(root);
        char **parts = (char **)calloc(count == 0u ? 1u : count,
                                       sizeof(*parts));
        size_t part_count = 0u;
        size_t total = 2u;
        size_t i;

        if (parts == NULL) {
            retk_json_free(root);
            return RETK_E_OUT_OF_MEMORY;
        }
        for (i = 0u; i < count; ++i) {
            const retk_json_value_t *item = retk_json_value_at(root, i);
            char *response = NULL;

            status = handle_value(ctx, item, &response);
            if (status != RETK_OK) {
                for (i = 0u; i < part_count; ++i) {
                    free(parts[i]);
                }
                free(parts);
                retk_json_free(root);
                return status;
            }
            if (response != NULL) {
                total += strlen(response) + 1u;
                if (total > RETK_MCP_BATCH_MAX) {
                    free(response);
                    for (i = 0u; i < part_count; ++i) {
                        free(parts[i]);
                    }
                    free(parts);
                    retk_json_free(root);
                    retk_error_set(RETK_E_INTERNAL,
                                   "mcp: batch response too large");
                    return RETK_E_INTERNAL;
                }
                parts[part_count++] = response;
            }
        }
        if (part_count == 0u) {
            free(parts);
            retk_json_free(root);
            return RETK_OK;
        }
        {
            char *joined = (char *)malloc(total);
            size_t offset = 0u;

            if (joined == NULL) {
                for (i = 0u; i < part_count; ++i) {
                    free(parts[i]);
                }
                free(parts);
                retk_json_free(root);
                return RETK_E_OUT_OF_MEMORY;
            }
            joined[offset++] = '[';
            for (i = 0u; i < part_count; ++i) {
                size_t length = strlen(parts[i]);

                if (i > 0u) {
                    joined[offset++] = ',';
                }
                memcpy(joined + offset, parts[i], length);
                offset += length;
                free(parts[i]);
            }
            joined[offset++] = ']';
            joined[offset] = '\0';
            *out = joined;
        }
        free(parts);
        retk_json_free(root);
        return RETK_OK;
    }

    status = handle_value(ctx, root, out);
    retk_json_free(root);
    return status;
}

/* -------------------------------------------------------------- transport */

static char *read_line(FILE *input, size_t *out_len)
{
    size_t cap = 256u;
    size_t len = 0u;
    char *buffer = (char *)malloc(cap);
    int c;

    if (buffer == NULL) {
        return NULL;
    }
    for (;;) {
        c = fgetc(input);
        if (c == EOF) {
            break;
        }
        if (c == '\n') {
            break;
        }
        if (len + 1u >= cap) {
            char *grown;

            if (cap >= RETK_MCP_MESSAGE_MAX) {
                free(buffer);
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "mcp: message exceeds the size limit");
                return NULL;
            }
            cap *= 2u;
            if (cap > RETK_MCP_MESSAGE_MAX) {
                cap = RETK_MCP_MESSAGE_MAX;
            }
            grown = (char *)realloc(buffer, cap);
            if (grown == NULL) {
                free(buffer);
                return NULL;
            }
            buffer = grown;
        }
        buffer[len++] = (char)c;
    }
    if (c == EOF && len == 0u) {
        free(buffer);
        return NULL;
    }
    if (len > 0u && buffer[len - 1u] == '\r') {
        len--;
    }
    buffer[len] = '\0';
    *out_len = len;
    return buffer;
}

static int ascii_prefix_ieq(const char *text, const char *prefix)
{
    while (*prefix != '\0') {
        char a = *text++;
        char b = *prefix++;

        if (a >= 'A' && a <= 'Z') {
            a = (char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (char)(b - 'A' + 'a');
        }
        if (a != b) {
            return 0;
        }
    }
    return 1;
}

static char *read_framed(FILE *input, size_t *out_len)
{
    char *header = read_line(input, out_len);
    char *buffer;
    size_t length = 0u;
    const char *digits;
    size_t i;

    if (header == NULL) {
        return NULL;
    }
    digits = header + strlen("Content-Length:");
    while (*digits == ' ') {
        digits++;
    }
    for (i = 0u; digits[i] != '\0'; ++i) {
        if (digits[i] < '0' || digits[i] > '9') {
            free(header);
            return NULL;
        }
        if (length > (RETK_MCP_MESSAGE_MAX - (size_t)(digits[i] - '0')) /
                         10u) {
            free(header);
            return NULL;
        }
        length = length * 10u + (size_t)(digits[i] - '0');
    }
    free(header);
    for (;;) {
        char *line = read_line(input, out_len);

        if (line == NULL) {
            return NULL;
        }
        if (line[0] == '\0') {
            free(line);
            break;
        }
        free(line);
    }
    if (length == 0u || length > RETK_MCP_MESSAGE_MAX) {
        return NULL;
    }
    buffer = (char *)malloc(length + 1u);
    if (buffer == NULL) {
        return NULL;
    }
    if (fread(buffer, 1u, length, input) != length) {
        free(buffer);
        return NULL;
    }
    buffer[length] = '\0';
    *out_len = length;
    return buffer;
}

static char *read_message(FILE *input, size_t *out_len)
{
    for (;;) {
        char *line = read_line(input, out_len);

        if (line == NULL) {
            return NULL;
        }
        if (line[0] == '\0') {
            free(line);
            continue;
        }
        if (ascii_prefix_ieq(line, "Content-Length:")) {
            free(line);
            return read_framed(input, out_len);
        }
        return line;
    }
}

retk_status_t retk_mcp_serve(retk_context_t *ctx)
{
    retk_status_t result = RETK_OK;

#ifdef _WIN32
    (void)_setmode(_fileno(stdin), _O_BINARY);
    (void)_setmode(_fileno(stdout), _O_BINARY);
#endif
    for (;;) {
        size_t length = 0u;
        char *message = read_message(stdin, &length);
        char *response = NULL;
        retk_status_t status;

        if (message == NULL) {
            break;
        }
        status = retk_mcp_handle_message(ctx, message, length, &response);
        free(message);
        if (status != RETK_OK) {
            const retk_error_t *error = retk_last_error();

            (void)fprintf(stderr, "retk mcp: %s\n",
                          error != NULL && error->message[0] != '\0'
                              ? error->message
                              : retk_status_string(status));
            result = status;
            break;
        }
        if (response != NULL) {
            size_t response_len = strlen(response);

            if (fwrite(response, 1u, response_len, stdout) != response_len ||
                fputc('\n', stdout) == EOF || fflush(stdout) != 0) {
                free(response);
                retk_error_set(RETK_E_IO, "mcp: stdout write failed");
                return RETK_E_IO;
            }
            free(response);
        }
    }
    return result;
}
