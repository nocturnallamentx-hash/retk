#include "internal/decompiler_internal.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct retk_sidecar_client {
    retk_sidecar_transport_t transport;
    void *user;
    uint32_t timeout_ms;
    uint64_t next_id;
    atomic_int cancelled;
};

static const char *after_key(const char *line, const char *key)
{
    char needle[96];
    const char *at;
    const char *colon;

    if (snprintf(needle, sizeof(needle), "\"%s\"", key) < 0) {
        return NULL;
    }
    at = strstr(line, needle);
    if (at == NULL) {
        return NULL;
    }
    colon = strchr(at + strlen(needle), ':');
    if (colon == NULL) {
        return NULL;
    }
    ++colon;
    while (*colon == ' ' || *colon == '\t') {
        ++colon;
    }
    return colon;
}

static int json_int(const char *line, const char *key, int64_t *out)
{
    const char *p = after_key(line, key);
    char *end = NULL;
    long long value;

    if (p == NULL) {
        return 0;
    }
    value = strtoll(p, &end, 10);
    if (end == p) {
        return 0;
    }
    *out = (int64_t)value;
    return 1;
}

static int json_double(const char *line, const char *key, double *out)
{
    const char *p = after_key(line, key);
    char *end = NULL;
    double value;

    if (p == NULL) {
        return 0;
    }
    value = strtod(p, &end);
    if (end == p) {
        return 0;
    }
    *out = value;
    return 1;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

static int json_string(const char *line, const char *key,
                       char *dst, size_t cap)
{
    const char *p = after_key(line, key);
    size_t used = 0;

    if (p == NULL || *p != '"') {
        return 0;
    }
    ++p;
    while (*p != '\0' && *p != '"') {
        char c = *p++;

        if (c == '\\') {
            char esc = *p++;
            char decoded;

            switch (esc) {
            case 'n':  decoded = '\n'; break;
            case 'r':  decoded = '\r'; break;
            case 't':  decoded = '\t'; break;
            case 'b':  decoded = '\b'; break;
            case 'f':  decoded = '\f'; break;
            case '"':  decoded = '"';  break;
            case '\\': decoded = '\\'; break;
            case '/':  decoded = '/';  break;
            case 'u': {
                int i;
                int ok = 1;

                for (i = 0; i < 4; ++i) {
                    if (hex_value(p[i]) < 0) { ok = 0; }
                }
                if (!ok) {
                    return 0;
                }
                p += 4;
                decoded = '?';
                break;
            }
            default:
                return 0;
            }
            c = decoded;
        }
        if (cap == 0u || used >= cap - 1u) {
            return 0;
        }
        dst[used++] = c;
    }
    if (*p != '"') {
        return 0;
    }
    dst[used] = '\0';
    return 1;
}

static retk_status_t error_status(const char *line)
{
    char code[64];

    if (!json_string(line, "code", code, sizeof(code))) {
        return RETK_E_INTERNAL;
    }
    if (strcmp(code, "RETK_E_NOT_FOUND") == 0) { return RETK_E_NOT_FOUND; }
    if (strcmp(code, "RETK_E_UNSUPPORTED") == 0) { return RETK_E_UNSUPPORTED; }
    if (strcmp(code, "RETK_E_TIMEOUT") == 0) { return RETK_E_TIMEOUT; }
    if (strcmp(code, "RETK_E_FORMAT") == 0) { return RETK_E_FORMAT; }
    if (strcmp(code, "RETK_E_CANCELLED") == 0) { return RETK_E_CANCELLED; }
    return RETK_E_INTERNAL;
}

retk_status_t retk_sidecar_create(const retk_sidecar_transport_t *transport,
                                  void *user, uint32_t timeout_ms,
                                  retk_sidecar_client_t **out)
{
    retk_sidecar_client_t *c;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (transport == NULL || transport->write_line == NULL ||
        transport->read_line == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    c = (retk_sidecar_client_t *)calloc(1, sizeof(*c));
    if (c == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    c->transport = *transport;
    c->user = user;
    c->timeout_ms = timeout_ms;
    c->next_id = 1u;
    atomic_init(&c->cancelled, 0);
    *out = c;
    return RETK_OK;
}

void retk_sidecar_destroy(retk_sidecar_client_t *client)
{
    free(client);
}

retk_status_t retk_sidecar_cancel(retk_sidecar_client_t *client)
{
    if (client == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    atomic_store(&client->cancelled, 1);
    if (client->transport.cancel != NULL) {
        return client->transport.cancel(client->user);
    }
    return RETK_OK;
}

void retk_sidecar_result_free(retk_sidecar_result_t *result)
{
    if (result == NULL) {
        return;
    }
    free(result->pseudocode);
    free(result->name);
    free(result->engine);
    memset(result, 0, sizeof(*result));
}

static char *copy_string(const char *src)
{
    size_t len = strlen(src) + 1u;
    char *copy = (char *)malloc(len);

    if (copy != NULL) {
        memcpy(copy, src, len);
    }
    return copy;
}


static retk_status_t request(retk_sidecar_client_t *client,
                             const char *method, const char *params,
                             char *response, size_t cap)
{
    char envelope[2048];
    int64_t id;
    int64_t response_id;
    int n;
    int events = 0;
    retk_status_t st;

    atomic_store(&client->cancelled, 0);
    id = (int64_t)client->next_id++;
    n = snprintf(envelope, sizeof(envelope),
                 "{\"v\":%u,\"id\":%lld,\"method\":\"%s\","
                 "\"params\":%s}\n",
                 RETK_SIDECAR_PROTOCOL_VERSION, (long long)id, method,
                 params);
    if (n < 0 || (size_t)n >= sizeof(envelope)) {
        return RETK_E_INVALID_ARGUMENT;
    }
    st = client->transport.write_line(client->user, envelope, (size_t)n);
    if (st != RETK_OK) {
        return st;
    }

    while (events < (int)RETK_SIDECAR_MAX_EVENTS) {
        ++events;
        st = client->transport.read_line(client->user, response, cap,
                                         client->timeout_ms);
        if (st != RETK_OK) {
            return st;
        }
        if (atomic_load(&client->cancelled)) {
            return RETK_E_CANCELLED;
        }
        if (!json_int(response, "id", &response_id) || response_id != id) {
            continue; /* progress event or stale response */
        }
        if (strstr(response, "\"error\"") != NULL) {
            return error_status(response);
        }
        if (strstr(response, "\"result\"") != NULL) {
            return RETK_OK;
        }
    }
    return RETK_E_TIMEOUT;
}

static retk_status_t retk_sidecar_decompile_impl(
    retk_sidecar_client_t *client, const char *binary_id, uint64_t address,
    int has_range, uint64_t range_start, uint64_t range_end,
    retk_sidecar_result_t *out)
{
    char *line;
    char params[256];
    char name[160] = { 0 };
    char engine[64] = { 0 };
    double confidence = 0.0;
    uint64_t result_address = 0;
    int n;
    retk_status_t st;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (client == NULL || binary_id == NULL ||
        strlen(binary_id) > RETK_SIDECAR_MAX_ID ||
        (has_range && (range_start >= range_end ||
                       range_end - range_start >
                           RETK_SIDECAR_MAX_RANGE_BYTES))) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (has_range) {
        n = snprintf(
            params, sizeof(params),
            "{\"binary\":\"%s\",\"address\":\"0x%llx\","
            "\"range\":{\"start\":\"0x%llx\",\"end\":\"0x%llx\"}}",
            binary_id, (unsigned long long)address,
            (unsigned long long)range_start, (unsigned long long)range_end);
    } else {
        n = snprintf(params, sizeof(params),
                     "{\"binary\":\"%s\",\"address\":\"0x%llx\"}",
                     binary_id, (unsigned long long)address);
    }
    if (n < 0 || (size_t)n >= sizeof(params)) {
        return RETK_E_INVALID_ARGUMENT;
    }

    line = (char *)malloc(RETK_SIDECAR_MAX_PSEUDO);
    if (line == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    st = request(client, "decompile.function", params, line,
                 RETK_SIDECAR_MAX_PSEUDO);
    if (st != RETK_OK) {
        free(line);
        return st;
    }

    out->pseudocode = (char *)malloc(RETK_SIDECAR_MAX_PSEUDO);
    if (out->pseudocode == NULL) {
        free(line);
        return RETK_E_OUT_OF_MEMORY;
    }
    if (!json_string(line, "pseudocode", out->pseudocode,
                     RETK_SIDECAR_MAX_PSEUDO)) {
        retk_sidecar_result_free(out);
        free(line);
        return RETK_E_FORMAT;
    }
    (void)json_double(line, "confidence", &confidence);
    (void)json_string(line, "name", name, sizeof(name));
    (void)json_string(line, "engine", engine, sizeof(engine));
    {
        const char *hex = after_key(line, "address");
        unsigned long long parsed = 0;

        if (hex != NULL && *hex == '"') {
            char *end = NULL;

            ++hex;
            parsed = strtoull(hex, &end, 16);
            (void)end;
        }
        result_address = (uint64_t)parsed;
    }
    out->name = copy_string(name);
    out->engine = copy_string(engine);
    out->confidence = confidence;
    out->address = result_address;
    out->range_start = range_start;
    out->range_end = range_end;
    out->has_range = has_range;
    if (out->name == NULL || out->engine == NULL) {
        retk_sidecar_result_free(out);
        free(line);
        return RETK_E_OUT_OF_MEMORY;
    }
    free(line);
    return RETK_OK;
}

retk_status_t retk_sidecar_decompile(retk_sidecar_client_t *client,
                                     const char *binary_id, uint64_t address,
                                     retk_sidecar_result_t *out)
{
    return retk_sidecar_decompile_impl(client, binary_id, address, 0, 0u, 0u,
                                       out);
}

retk_status_t retk_sidecar_decompile_range(retk_sidecar_client_t *client,
                                           const char *binary_id,
                                           uint64_t address,
                                           uint64_t range_start,
                                           uint64_t range_end,
                                           retk_sidecar_result_t *out)
{
    return retk_sidecar_decompile_impl(client, binary_id, address, 1,
                                       range_start, range_end, out);
}

retk_status_t retk_sidecar_session_open(retk_sidecar_client_t *client,
                                        int *protocol_version,
                                        char *engine, size_t cap)
{
    char *line;
    int64_t version = RETK_SIDECAR_PROTOCOL_VERSION;
    char reported[64] = { 0 };
    retk_status_t st;

    if (client == NULL || protocol_version == NULL || engine == NULL ||
        cap == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *protocol_version = 0;
    engine[0] = '\0';
    line = (char *)malloc(RETK_SIDECAR_MAX_PSEUDO);
    if (line == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    st = request(client, "session.open", "{}", line,
                 RETK_SIDECAR_MAX_PSEUDO);
    if (st != RETK_OK) {
        free(line);
        return st;
    }
    (void)json_int(line, "v", &version);
    (void)json_string(line, "ghidra_version", reported, sizeof(reported));
    if (reported[0] == '\0') {
        (void)json_string(line, "engine", reported, sizeof(reported));
    }
    if (strlen(reported) >= cap) {
        free(line);
        return RETK_E_OUT_OF_MEMORY;
    }
    strcpy(engine, reported);
    *protocol_version = (int)(version < (int64_t)RETK_SIDECAR_PROTOCOL_VERSION
                                  ? version
                                  : (int64_t)RETK_SIDECAR_PROTOCOL_VERSION);
    free(line);
    return *protocol_version > 0 ? RETK_OK : RETK_E_FORMAT;
}
