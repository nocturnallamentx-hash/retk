#include "decompiler/internal/decompiler_internal.h"

#include <stdio.h>
#include <string.h>

#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__);      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

typedef struct {
    char input[1024];
    size_t input_len;
    size_t input_pos;
    char output[1024];
    size_t output_len;
    int cancelled;
} fake_stream_t;

static retk_status_t fake_send(void *user, const char *bytes, size_t len,
                               uint32_t timeout_ms)
{
    fake_stream_t *f = (fake_stream_t *)user;

    (void)timeout_ms;
    if (f->output_len + len >= sizeof(f->output)) {
        return RETK_E_IO;
    }
    memcpy(f->output + f->output_len, bytes, len);
    f->output_len += len;
    f->output[f->output_len] = '\0';
    return RETK_OK;
}

static retk_status_t fake_recv(void *user, char *line, size_t cap,
                               uint32_t timeout_ms)
{
    fake_stream_t *f = (fake_stream_t *)user;
    size_t i;

    (void)timeout_ms;
    for (i = f->input_pos; i < f->input_len; ++i) {
        if (f->input[i] == '\n') {
            size_t len = i - f->input_pos + 1u;

            if (len >= cap) {
                return RETK_E_IO;
            }
            memcpy(line, f->input + f->input_pos, len);
            line[len] = '\0';
            f->input_pos += len;
            return RETK_OK;
        }
    }
    return RETK_E_TIMEOUT;
}

static retk_status_t fake_cancel(void *user)
{
    ((fake_stream_t *)user)->cancelled = 1;
    return RETK_OK;
}

static void fake_close(void *user)
{
    (void)user;
}

int main(void)
{
    fake_stream_t f;
    retk_byte_stream_t stream = { fake_send, fake_recv, fake_cancel,
                                  fake_close };
    retk_sidecar_transport_t transport;
    void *transport_user = NULL;
    char line[128];
    retk_status_t st;

    memset(&f, 0, sizeof(f));
 strcpy(f.input, "{\"v\":1,\"id\":1,\"result\":{}}\nsecond\n");
    f.input_len = strlen(f.input);

    CHECK(retk_stream_transport_create(&stream, &f, &transport,
                                       &transport_user) == RETK_OK);
    CHECK(transport_user != NULL);
    CHECK(transport.write_line != NULL && transport.read_line != NULL);
    CHECK(transport.write_line(transport_user, "ping\n", 5u) == RETK_OK);
    CHECK(f.output_len == 5u && strcmp(f.output, "ping\n") == 0);
    CHECK(transport.read_line(transport_user, line, sizeof(line), 100u) ==
          RETK_OK);
    CHECK(strcmp(line, "{\"v\":1,\"id\":1,\"result\":{}}\n") == 0);
    CHECK(transport.read_line(transport_user, line, sizeof(line), 100u) ==
          RETK_OK);
    CHECK(strcmp(line, "second\n") == 0);
    CHECK(transport.read_line(transport_user, line, sizeof(line), 100u) ==
          RETK_E_TIMEOUT);
    CHECK(transport.cancel(transport_user) == RETK_OK);
    CHECK(f.cancelled == 1);
    retk_stream_transport_destroy(transport_user);
    transport_user = NULL;
    CHECK(transport_user == NULL);

    CHECK(retk_stream_transport_create(NULL, &f, &transport,
                                       &transport_user) ==
          RETK_E_INVALID_ARGUMENT);
    CHECK(retk_stream_transport_create(&stream, &f, NULL,
                                       &transport_user) ==
          RETK_E_INVALID_ARGUMENT);

    st = retk_unix_transport_create("/tmp/retk.sock", 100u, &transport,
                                    &transport_user, NULL);
    CHECK(st == RETK_E_UNSUPPORTED || st == RETK_E_INVALID_ARGUMENT ||
          st == RETK_E_IO || st == RETK_E_PERMISSION ||
          st == RETK_OK);

    puts("stream_test: ok");
    return 0;
}
