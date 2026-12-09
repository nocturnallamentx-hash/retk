#include "internal/supervisor_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <process.h>
#define RETK_PID() (unsigned long)_getpid()
#else
#include <unistd.h>
#define RETK_PID() (unsigned long)getpid()
#endif

static void default_close_stream(void *user, void *stream)
{
    (void)user;
    retk_unix_stream_close(stream);
}

static uint32_t next_backoff(uint32_t failures)
{
    uint32_t backoff = RETK_SIDECAR_BASE_BACKOFF_MS;
    uint32_t i;

    for (i = 1u; i < failures; ++i) {
        if (backoff > RETK_SIDECAR_MAX_BACKOFF_MS / 2u) {
            return RETK_SIDECAR_MAX_BACKOFF_MS;
        }
        backoff *= 2u;
    }
    return backoff > RETK_SIDECAR_MAX_BACKOFF_MS
               ? RETK_SIDECAR_MAX_BACKOFF_MS : backoff;
}

static void teardown(retk_sidecar_supervisor_t *sup)
{
    if (sup->client != NULL) {
        retk_sidecar_destroy(sup->client);
        sup->client = NULL;
    }
    if (sup->transport_user != NULL) {
        retk_stream_transport_destroy(sup->transport_user);
        sup->transport_user = NULL;
    }
    if (sup->stream != NULL) {
        if (sup->spawner.close_stream != NULL) {
            sup->spawner.close_stream(sup->user, sup->stream);
        } else {
            retk_unix_stream_close(sup->stream);
        }
        sup->stream = NULL;
    }
    memset(&sup->transport, 0, sizeof(sup->transport));
    memset(&sup->session, 0, sizeof(sup->session));
}

static void stop(retk_sidecar_supervisor_t *sup)
{
    if (sup->running && sup->spawner.kill != NULL) {
        (void)sup->spawner.kill(sup->user);
    }
    sup->running = 0;
    teardown(sup);
}

static retk_status_t fail(retk_sidecar_supervisor_t *sup, uint64_t now_ms)
{
    stop(sup);
    ++sup->failures;
    if (sup->failures >= RETK_SIDECAR_MAX_FAILURES) {
        sup->given_up = 1;
        sup->retry_at_ms = UINT64_MAX;
        sup->backoff_ms = 0u;
        return RETK_E_UNSUPPORTED;
    }
    sup->backoff_ms = next_backoff(sup->failures);
    sup->retry_at_ms = now_ms + sup->backoff_ms;
    return RETK_E_STATE;
}

retk_status_t retk_supervisor_create(const retk_sidecar_spawner_t *spawner,
                                     void *user, const char *runtime_dir,
                                     uint32_t startup_timeout_ms,
                                     uint32_t query_timeout_ms,
                                     retk_sidecar_supervisor_t **out)
{
    retk_sidecar_supervisor_t *sup;
    int n;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (spawner == NULL || spawner->spawn == NULL || runtime_dir == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    n = snprintf(NULL, 0, "%s/decomp.%lu.sock", runtime_dir, RETK_PID());
    if (n < 0 || (size_t)n >= RETK_SUPERVISOR_PATH_MAX) {
        return RETK_E_INVALID_ARGUMENT;
    }
    sup = (retk_sidecar_supervisor_t *)calloc(1, sizeof(*sup));
    if (sup == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    sup->spawner = *spawner;
    sup->user = user;
    sup->startup_timeout_ms = startup_timeout_ms;
    sup->query_timeout_ms = query_timeout_ms;
    (void)snprintf(sup->socket_path, sizeof(sup->socket_path),
                   "%s/decomp.%lu.sock", runtime_dir, RETK_PID());
    *out = sup;
    return RETK_OK;
}

const char *retk_supervisor_socket_path(const retk_sidecar_supervisor_t *sup)
{
    return sup == NULL ? NULL : sup->socket_path;
}

retk_status_t retk_supervisor_start(retk_sidecar_supervisor_t *sup,
                                    uint64_t now_ms)
{
    retk_status_t st;

    if (sup == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (sup->running) {
        return RETK_OK;
    }
    if (sup->given_up) {
        return RETK_E_UNSUPPORTED;
    }

    st = sup->spawner.spawn(sup->user, sup->socket_path,
                            sup->startup_timeout_ms);
    if (st != RETK_OK) {
        return fail(sup, now_ms);
    }

    if (sup->spawner.connect != NULL) {
        st = sup->spawner.connect(sup->user, sup->socket_path,
                                  sup->query_timeout_ms, &sup->transport,
                                  &sup->transport_user, &sup->stream);
    } else {
        st = retk_unix_transport_create(sup->socket_path,
                                        sup->query_timeout_ms,
                                        &sup->transport,
                                        &sup->transport_user, &sup->stream);
    }
    if (st != RETK_OK) {
        return fail(sup, now_ms);
    }
    if (sup->spawner.close_stream == NULL) {
        sup->spawner.close_stream = default_close_stream;
    }

    st = retk_sidecar_create(&sup->transport, sup->transport_user,
                             sup->query_timeout_ms, &sup->client);
    if (st != RETK_OK) {
        return fail(sup, now_ms);
    }
    st = retk_sidecar_session_init(&sup->session, sup->client);
    if (st != RETK_OK) {
        return fail(sup, now_ms);
    }
    st = retk_sidecar_session_open_now(&sup->session, now_ms);
    if (st != RETK_OK) {
        return fail(sup, now_ms);
    }
    sup->running = 1;
    sup->failures = 0u;
    sup->backoff_ms = RETK_SIDECAR_BASE_BACKOFF_MS;
    return RETK_OK;
}

static retk_status_t retk_supervisor_decompile_impl(
    retk_sidecar_supervisor_t *sup, const char *binary_id, uint64_t address,
    int has_range, uint64_t range_start, uint64_t range_end,
    retk_sidecar_result_t *out, uint64_t now_ms)
{
    retk_status_t st;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (sup == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (has_range &&
        (range_start >= range_end ||
         range_end - range_start > RETK_SIDECAR_MAX_RANGE_BYTES)) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (!sup->running) {
        st = retk_supervisor_start(sup, now_ms);
        if (st != RETK_OK) {
            return st;
        }
    }
    if (has_range) {
        st = retk_sidecar_session_decompile_range(
            &sup->session, binary_id, address, range_start, range_end, out,
            now_ms);
    } else {
        st = retk_sidecar_session_decompile(&sup->session, binary_id, address,
                                            out, now_ms);
    }
    if (st != RETK_OK && st != RETK_E_CANCELLED) {
        (void)fail(sup, now_ms);
    }
    return st;
}

retk_status_t retk_supervisor_decompile(retk_sidecar_supervisor_t *sup,
                                        const char *binary_id,
                                        uint64_t address,
                                        retk_sidecar_result_t *out,
                                        uint64_t now_ms)
{
    return retk_supervisor_decompile_impl(sup, binary_id, address, 0, 0u, 0u,
                                          out, now_ms);
}

retk_status_t retk_supervisor_decompile_range(
    retk_sidecar_supervisor_t *sup, const char *binary_id, uint64_t address,
    uint64_t range_start, uint64_t range_end, retk_sidecar_result_t *out,
    uint64_t now_ms)
{
    return retk_supervisor_decompile_impl(
        sup, binary_id, address, 1, range_start, range_end, out, now_ms);
}

retk_status_t retk_supervisor_tick(retk_sidecar_supervisor_t *sup,
                                   uint64_t now_ms)
{
    if (sup == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (sup->running || sup->given_up || sup->failures == 0u ||
        now_ms < sup->retry_at_ms) {
        return RETK_OK;
    }
    return retk_supervisor_start(sup, now_ms);
}

void retk_supervisor_destroy(retk_sidecar_supervisor_t *sup)
{
    if (sup == NULL) {
        return;
    }
    stop(sup);
    free(sup);
}
