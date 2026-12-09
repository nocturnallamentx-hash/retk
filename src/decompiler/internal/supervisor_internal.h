#ifndef RETK_SUPERVISOR_INTERNAL_H
#define RETK_SUPERVISOR_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "decompiler_internal.h"

typedef struct {
    retk_status_t (*spawn)(void *user, const char *socket_path,
                           uint32_t startup_timeout_ms);
    retk_status_t (*kill)(void *user);
    /* Optional: inject a transport instead of a real AF_UNIX socket. */
    retk_status_t (*connect)(void *user, const char *socket_path,
                             uint32_t timeout_ms,
                             retk_sidecar_transport_t *out,
                             void **out_transport_user, void **out_stream);
    void (*close_stream)(void *user, void *stream);
} retk_sidecar_spawner_t;

#define RETK_SUPERVISOR_PATH_MAX 256u

typedef struct {
    retk_sidecar_spawner_t spawner;
    void *user;
    char socket_path[RETK_SUPERVISOR_PATH_MAX];
    uint32_t startup_timeout_ms;
    uint32_t query_timeout_ms;
    retk_sidecar_transport_t transport;
    void *transport_user;
    void *stream;
    retk_sidecar_client_t *client;
    retk_sidecar_session_t session;
    uint32_t failures;
    uint64_t retry_at_ms;
    uint32_t backoff_ms;
    int running;
    int given_up;
} retk_sidecar_supervisor_t;

retk_status_t retk_supervisor_create(const retk_sidecar_spawner_t *spawner,
                                     void *user, const char *runtime_dir,
                                     uint32_t startup_timeout_ms,
                                     uint32_t query_timeout_ms,
                                     retk_sidecar_supervisor_t **out);
retk_status_t retk_supervisor_start(retk_sidecar_supervisor_t *sup,
                                    uint64_t now_ms);
retk_status_t retk_supervisor_decompile(retk_sidecar_supervisor_t *sup,
                                        const char *binary_id,
                                        uint64_t address,
                                        retk_sidecar_result_t *out,
                                        uint64_t now_ms);
retk_status_t retk_supervisor_decompile_range(
    retk_sidecar_supervisor_t *sup, const char *binary_id, uint64_t address,
    uint64_t range_start, uint64_t range_end, retk_sidecar_result_t *out,
    uint64_t now_ms);
retk_status_t retk_supervisor_tick(retk_sidecar_supervisor_t *sup,
                                   uint64_t now_ms);
void retk_supervisor_destroy(retk_sidecar_supervisor_t *sup);
const char *retk_supervisor_socket_path(const retk_sidecar_supervisor_t *sup);

/* Real process launcher with resource limits (ADR-0001 §8). */
retk_status_t retk_sidecar_spawn_process(const char *python_path,
                                         const char *script_path,
                                         const char *socket_path,
                                         uint64_t max_memory_bytes,
                                         uint32_t max_cpu_seconds);
void retk_unix_stream_close(void *stream);

#endif /* RETK_SUPERVISOR_INTERNAL_H */
