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
    char responses[8][4096];
    int count;
    int next;
    retk_status_t read_status;
    int cancelled;
} fake_t;

static retk_status_t fake_write(void *user, const char *line, size_t len)
{
    (void)user;
    (void)line;
    (void)len;
    return RETK_OK;
}

static retk_status_t fake_read(void *user, char *line, size_t cap,
                               uint32_t timeout_ms)
{
    fake_t *f = (fake_t *)user;

    (void)timeout_ms;
    if (f->read_status != RETK_OK) {
        return f->read_status;
    }
    if (f->next >= f->count) {
        return RETK_E_TIMEOUT;
    }
    if (strlen(f->responses[f->next]) >= cap) {
        return RETK_E_IO;
    }
    strcpy(line, f->responses[f->next++]);
    return RETK_OK;
}

static retk_status_t fake_cancel(void *user)
{
    ((fake_t *)user)->cancelled = 1;
    return RETK_OK;
}

static void add(fake_t *f, const char *text)
{
    if (f->count < 8) {
        snprintf(f->responses[f->count], sizeof(f->responses[0]), "%s",
                 text);
        ++f->count;
    }
}

int main(void)
{
    retk_sidecar_transport_t transport = { fake_write, fake_read, fake_cancel };
    fake_t f;
    retk_sidecar_client_t *client = NULL;
    retk_sidecar_session_t session;
    retk_sidecar_result_t result;
    uint64_t now = 1000u;
    retk_status_t st;

    memset(&f, 0, sizeof(f));
    CHECK(retk_sidecar_create(&transport, &f, 500u, &client) == RETK_OK);
    CHECK(retk_sidecar_session_init(&session, client) == RETK_OK);
    CHECK(session.state == RETK_SIDECAR_STOPPED);

    add(&f, "{\"v\":1,\"id\":1,\"result\":{\"session_id\":\"s\","
            "\"ghidra_version\":\"11.0\",\"jdk\":\"21\"}}\n");
    st = retk_sidecar_session_open_now(&session, now);
    CHECK(st == RETK_OK);
    CHECK(session.state == RETK_SIDECAR_READY);
    CHECK(session.protocol_version == 1);
    CHECK(strcmp(session.engine, "11.0") == 0);

    add(&f, "{\"v\":1,\"id\":2,\"result\":{\"address\":\"0x401200\","
            "\"name\":\"FUN_401200\",\"engine\":\"ghidra-pyghidra\","
            "\"confidence\":0.8,\"pseudocode\":\"return 0;\"}}\n");
    st = retk_sidecar_session_decompile(&session, "sha256:ab", 0x401200u,
                                        &result, now);
    CHECK(st == RETK_OK);
    CHECK(result.pseudocode != NULL);
    CHECK(session.state == RETK_SIDECAR_READY);
    retk_sidecar_result_free(&result);

    /* Failure degrades to empty result and enters FAILED with backoff. */
    f.read_status = RETK_E_IO;
    st = retk_sidecar_session_decompile(&session, "sha256:ab", 0x401300u,
                                        &result, now);
    CHECK(st == RETK_E_IO);
    CHECK(result.pseudocode == NULL);
    CHECK(session.state == RETK_SIDECAR_FAILED);
    CHECK(session.failures == 1u && session.backoff_ms == 50u);
    CHECK(session.retry_at_ms == now + 50u);
    CHECK(retk_sidecar_session_tick(&session, now + 10u) == RETK_OK);
    CHECK(session.state == RETK_SIDECAR_FAILED);

    /* Retry at the deadline succeeds and resets the failure count. */
    f.read_status = RETK_OK;
    add(&f, "{\"v\":1,\"id\":4,\"result\":{\"ghidra_version\":\"11.0\"}}\n");
    CHECK(retk_sidecar_session_tick(&session, now + 60u) == RETK_OK);
    CHECK(session.state == RETK_SIDECAR_READY);
    CHECK(session.failures == 0u);

    /* Repeated handshake failures give up after MAX_FAILURES. */
    f.read_status = RETK_E_IO;
    now += 1000u;
    for (;;) {
        st = retk_sidecar_session_decompile(&session, "sha256:ab", 0u,
                                            &result, now);
        if (session.state == RETK_SIDECAR_STOPPED) {
            break;
        }
        CHECK(st != RETK_OK);
        now += 5000u;
    }
    CHECK(session.failures == RETK_SIDECAR_MAX_FAILURES);
    CHECK(retk_sidecar_session_open_now(&session, now) ==
          RETK_E_UNSUPPORTED);
    CHECK(retk_sidecar_session_decompile(&session, "sha256:ab", 0u, &result,
                                         now) == RETK_E_UNSUPPORTED);

    retk_sidecar_session_close(&session);
    CHECK(session.state == RETK_SIDECAR_STOPPED);
    CHECK(f.cancelled == 1);
    retk_sidecar_destroy(client);
    puts("session_test: ok");
    return 0;
}
