#include "internal/decompiler_internal.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    retk_byte_stream_t stream;
    void *user;
} stream_ctx_t;

static retk_status_t stream_write(void *user, const char *line, size_t len)
{
    stream_ctx_t *ctx = (stream_ctx_t *)user;

    return ctx->stream.send(ctx->user, line, len, 0u);
}

static retk_status_t stream_read(void *user, char *line, size_t cap,
                                 uint32_t timeout_ms)
{
    stream_ctx_t *ctx = (stream_ctx_t *)user;

    return ctx->stream.recv_line(ctx->user, line, cap, timeout_ms);
}

static retk_status_t stream_cancel(void *user)
{
    stream_ctx_t *ctx = (stream_ctx_t *)user;

    if (ctx->stream.cancel == NULL) {
        return RETK_OK;
    }
    return ctx->stream.cancel(ctx->user);
}

retk_status_t retk_stream_transport_create(const retk_byte_stream_t *stream,
                                           void *user,
                                           retk_sidecar_transport_t *out,
                                           void **out_transport_user)
{
    stream_ctx_t *ctx;

    if (out == NULL || out_transport_user == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    *out_transport_user = NULL;
    if (stream == NULL || stream->send == NULL || stream->recv_line == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    ctx = (stream_ctx_t *)malloc(sizeof(*ctx));
    if (ctx == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    ctx->stream = *stream;
    ctx->user = user;
    out->write_line = stream_write;
    out->read_line = stream_read;
    out->cancel = stream_cancel;
    *out_transport_user = ctx;
    return RETK_OK;
}

void retk_stream_transport_destroy(void *transport_user)
{
    free(transport_user);
}
