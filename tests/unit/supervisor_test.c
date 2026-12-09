#include "decompiler/internal/supervisor_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__);      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

typedef struct {
    int spawned;
    int killed;
    int spawn_fail;
    int connect_fail;
    int decompile_ok;
    char pending[8][1024];
    int count;
    int next;
} fake_t;

static void queue(fake_t *f, const char *text)
{
    if (f->count < 8) {
        snprintf(f->pending[f->count], sizeof(f->pending[0]), "%s", text);
        ++f->count;
    }
}

static retk_status_t fake_send(void *user, const char *bytes, size_t len,
                               uint32_t timeout_ms)
{
    fake_t *f = (fake_t *)user;
    const char *id_at = strstr(bytes, "\"id\":");
    long long id = 1;
    char response[512];

    (void)len;
    (void)timeout_ms;
    if (id_at != NULL) {
        id = strtoll(id_at + 5, NULL, 10);
    }
    if (strstr(bytes, "session.open") != NULL) {
        snprintf(response, sizeof(response),
                 "{\"v\":1,\"id\":%lld,\"result\":{\"ghidra_version\":\"mock\"}}\n",
                 id);
    } else if (f->decompile_ok) {
        snprintf(response, sizeof(response),
                 "{\"v\":1,\"id\":%lld,\"result\":{\"address\":\"0x401200\","
                 "\"engine\":\"mock\",\"confidence\":0.7,"
                 "\"pseudocode\":\"return 0;\"}}\n", id);
    } else {
        snprintf(response, sizeof(response),
                 "{\"v\":1,\"id\":%lld,\"error\":{\"code\":\"RETK_E_NOT_FOUND\","
                 "\"message\":\"no pseudocode\"}}\n", id);
    }
    queue(f, response);
    return RETK_OK;
}

static retk_status_t fake_recv(void *user, char *line, size_t cap,
                               uint32_t timeout_ms)
{
    fake_t *f = (fake_t *)user;

    (void)timeout_ms;
    if (f->next >= f->count) {
        return RETK_E_TIMEOUT;
    }
    if (strlen(f->pending[f->next]) >= cap) {
        return RETK_E_IO;
    }
    strcpy(line, f->pending[f->next++]);
    return RETK_OK;
}

static retk_status_t fake_spawn(void *user, const char *path,
                                uint32_t startup_timeout_ms)
{
    fake_t *f = (fake_t *)user;

    (void)path;
    (void)startup_timeout_ms;
    if (f->spawn_fail) {
        return RETK_E_IO;
    }
    ++f->spawned;
    return RETK_OK;
}

static retk_status_t fake_kill(void *user)
{
    ++((fake_t *)user)->killed;
    return RETK_OK;
}

static retk_status_t fake_connect(void *user, const char *path,
                                  uint32_t timeout_ms,
                                  retk_sidecar_transport_t *out,
                                  void **out_transport_user, void **out_stream)
{
    fake_t *f = (fake_t *)user;
    retk_byte_stream_t stream = { fake_send, fake_recv, NULL, NULL };
    retk_status_t st;

    (void)path;
    (void)timeout_ms;
    if (f->connect_fail) {
        return RETK_E_IO;
    }
    st = retk_stream_transport_create(&stream, f, out, out_transport_user);
    if (st == RETK_OK) {
        *out_stream = f;
    }
    return st;
}

static void fake_close_stream(void *user, void *stream)
{
    (void)user;
    (void)stream;
}

int main(void)
{
    retk_sidecar_spawner_t spawner = {
        fake_spawn, fake_kill, fake_connect, fake_close_stream
    };
    fake_t f;
    retk_sidecar_supervisor_t *sup = NULL;
    retk_sidecar_result_t result;
    retk_status_t st;

    memset(&f, 0, sizeof(f));
    CHECK(retk_supervisor_create(NULL, &f, "/tmp", 100u, 100u, &sup) ==
          RETK_E_INVALID_ARGUMENT);
    CHECK(retk_supervisor_create(&spawner, &f, "/tmp", 100u, 100u, &sup) ==
          RETK_OK);
    CHECK(strstr(retk_supervisor_socket_path(sup), "/tmp/decomp.") != NULL);

    f.decompile_ok = 1;
    st = retk_supervisor_start(sup, 1000u);
    CHECK(st == RETK_OK);
    CHECK(sup->running == 1 && f.spawned == 1);

    st = retk_supervisor_decompile(sup, "sha256:ab", 0x401200u, &result,
                                   1000u);
    CHECK(st == RETK_OK && result.pseudocode != NULL);
    retk_sidecar_result_free(&result);

    f.decompile_ok = 0;
    st = retk_supervisor_decompile(sup, "sha256:ab", 0x401300u, &result,
                                   1000u);
    CHECK(st == RETK_E_NOT_FOUND);
    CHECK(result.pseudocode == NULL && sup->running == 0);
    CHECK(sup->failures == 1u && sup->backoff_ms == 50u);
    CHECK(sup->retry_at_ms == 1050u && f.killed == 1);

    CHECK(retk_supervisor_tick(sup, 1010u) == RETK_OK);
    CHECK(sup->running == 0);
    f.decompile_ok = 1;
    CHECK(retk_supervisor_tick(sup, 1060u) == RETK_OK);
    CHECK(sup->running == 1 && f.spawned == 2 && sup->failures == 0u);

    f.decompile_ok = 0;
    CHECK(retk_supervisor_decompile(sup, "sha256:ab", 0x401300u, &result,
                                    2000u) == RETK_E_NOT_FOUND);
    CHECK(sup->running == 0);
    f.spawn_fail = 1;
    CHECK(retk_supervisor_decompile(sup, "sha256:ab", 0x401300u, &result,
                                    2001u) == RETK_E_STATE);
    CHECK(sup->running == 0);
    retk_supervisor_destroy(sup);

    st = retk_sidecar_spawn_process(NULL, "mock.py", "/tmp/x.sock", 0u, 0u);
    CHECK(st == RETK_E_INVALID_ARGUMENT || st == RETK_E_UNSUPPORTED);
    puts("supervisor_test: ok");
    return 0;
}
