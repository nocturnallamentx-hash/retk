#include "internal/decompiler_internal.h"

#include <string.h>

static void record_failure(retk_sidecar_session_t *session, uint64_t now_ms)
{
    uint32_t backoff = RETK_SIDECAR_BASE_BACKOFF_MS;
    uint32_t i;

    ++session->failures;
    if (session->failures >= RETK_SIDECAR_MAX_FAILURES) {
        session->state = RETK_SIDECAR_STOPPED;
        session->retry_at_ms = UINT64_MAX;
        session->backoff_ms = 0u;
        return;
    }
    for (i = 1u; i < session->failures; ++i) {
        if (backoff > RETK_SIDECAR_MAX_BACKOFF_MS / 2u) {
            backoff = RETK_SIDECAR_MAX_BACKOFF_MS;
            break;
        }
        backoff *= 2u;
    }
    session->backoff_ms = backoff;
    session->retry_at_ms = now_ms + backoff;
    session->state = RETK_SIDECAR_FAILED;
}

retk_status_t retk_sidecar_session_init(retk_sidecar_session_t *session,
                                        retk_sidecar_client_t *client)
{
    if (session == NULL || client == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(session, 0, sizeof(*session));
    session->client = client;
    session->state = RETK_SIDECAR_STOPPED;
    return RETK_OK;
}

retk_status_t retk_sidecar_session_open_now(retk_sidecar_session_t *session,
                                            uint64_t now_ms)
{
    retk_status_t st;
    int version = 0;

    if (session == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (session->state == RETK_SIDECAR_READY ||
        session->state == RETK_SIDECAR_BUSY) {
        return RETK_OK;
    }
    if (session->state == RETK_SIDECAR_STOPPED &&
        session->failures >= RETK_SIDECAR_MAX_FAILURES) {
        return RETK_E_UNSUPPORTED;
    }
    if (session->state == RETK_SIDECAR_FAILED &&
        now_ms < session->retry_at_ms) {
        return RETK_E_STATE;
    }

    session->state = RETK_SIDECAR_STARTING;
    st = retk_sidecar_session_open(session->client, &version,
                                   session->engine, sizeof(session->engine));
    if (st != RETK_OK) {
        record_failure(session, now_ms);
        return st;
    }
    session->protocol_version = version;
    session->failures = 0u;
    session->backoff_ms = RETK_SIDECAR_BASE_BACKOFF_MS;
    session->state = RETK_SIDECAR_READY;
    return RETK_OK;
}

static retk_status_t retk_sidecar_session_decompile_impl(
    retk_sidecar_session_t *session, const char *binary_id, uint64_t address,
    int has_range, uint64_t range_start, uint64_t range_end,
    retk_sidecar_result_t *out, uint64_t now_ms)
{
    retk_status_t st;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (session == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (has_range &&
        (range_start >= range_end ||
         range_end - range_start > RETK_SIDECAR_MAX_RANGE_BYTES)) {
        return RETK_E_INVALID_ARGUMENT;
    }

    st = retk_sidecar_session_open_now(session, now_ms);
    if (st != RETK_OK) {
        return st;
    }
    session->state = RETK_SIDECAR_BUSY;
    if (has_range) {
        st = retk_sidecar_decompile_range(session->client, binary_id, address,
                                          range_start, range_end, out);
    } else {
        st = retk_sidecar_decompile(session->client, binary_id, address, out);
    }
    if (st == RETK_OK || st == RETK_E_CANCELLED) {
        session->state = RETK_SIDECAR_READY;
        return st;
    }
    record_failure(session, now_ms);
    /* No pseudocode here is a normal degradation, not an analysis failure. */
    return st;
}

retk_status_t retk_sidecar_session_decompile(retk_sidecar_session_t *session,
                                             const char *binary_id,
                                             uint64_t address,
                                             retk_sidecar_result_t *out,
                                             uint64_t now_ms)
{
    return retk_sidecar_session_decompile_impl(session, binary_id, address, 0,
                                               0u, 0u, out, now_ms);
}

retk_status_t retk_sidecar_session_decompile_range(
    retk_sidecar_session_t *session, const char *binary_id, uint64_t address,
    uint64_t range_start, uint64_t range_end, retk_sidecar_result_t *out,
    uint64_t now_ms)
{
    return retk_sidecar_session_decompile_impl(
        session, binary_id, address, 1, range_start, range_end, out, now_ms);
}

retk_status_t retk_sidecar_session_tick(retk_sidecar_session_t *session,
                                        uint64_t now_ms)
{
    if (session == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (session->state == RETK_SIDECAR_STOPPED &&
        session->failures >= RETK_SIDECAR_MAX_FAILURES) {
        return RETK_E_UNSUPPORTED;
    }
    if (session->state != RETK_SIDECAR_FAILED ||
        now_ms < session->retry_at_ms) {
        return RETK_OK;
    }
    return retk_sidecar_session_open_now(session, now_ms);
}

void retk_sidecar_session_close(retk_sidecar_session_t *session)
{
    if (session == NULL) {
        return;
    }
    if (session->client != NULL) {
        (void)retk_sidecar_cancel(session->client);
    }
    session->state = RETK_SIDECAR_STOPPED;
}
