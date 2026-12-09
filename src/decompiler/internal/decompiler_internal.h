#ifndef RETK_DECOMPILER_INTERNAL_H
#define RETK_DECOMPILER_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include <retk/retk.h>

#define RETK_SIDECAR_PROTOCOL_VERSION 1u
#define RETK_SIDECAR_MAX_LINE (8u * 1024u * 1024u)
#define RETK_SIDECAR_MAX_PSEUDO (1u << 20)
#define RETK_SIDECAR_MAX_ID 128u
#define RETK_SIDECAR_MAX_EVENTS 64u
#define RETK_SIDECAR_MAX_RANGE_BYTES UINT64_C(0x10000000)

/* The process/socket boundary stays outside this unit. A transport may be a
   Unix socket, a pipe or an in-memory fake; no Ghidra type crosses it. */
typedef struct {
    retk_status_t (*write_line)(void *user, const char *line, size_t len);
    retk_status_t (*read_line)(void *user, char *line, size_t cap,
                               uint32_t timeout_ms);
    retk_status_t (*cancel)(void *user);
} retk_sidecar_transport_t;

typedef struct {
    char *pseudocode;
    char *name;
    char *engine;
    double confidence;
    uint64_t address;
    uint64_t range_start;
    uint64_t range_end;
    int has_range;
} retk_sidecar_result_t;

typedef struct retk_sidecar_client retk_sidecar_client_t;

retk_status_t retk_sidecar_create(const retk_sidecar_transport_t *transport,
                                  void *user, uint32_t timeout_ms,
                                  retk_sidecar_client_t **out);
void retk_sidecar_destroy(retk_sidecar_client_t *client);
retk_status_t retk_sidecar_cancel(retk_sidecar_client_t *client);

/* ADR-0001 §6.3: {"v":1,"id":N,"method":"decompile.function",...}.
   Timeout, cancellation and any protocol fault return an empty result; the
   caller degrades to "no pseudocode" and keeps the static analysis. */
retk_status_t retk_sidecar_decompile(retk_sidecar_client_t *client,
                                     const char *binary_id, uint64_t address,
                                     retk_sidecar_result_t *out);
retk_status_t retk_sidecar_decompile_range(retk_sidecar_client_t *client,
                                           const char *binary_id,
                                           uint64_t address,
                                           uint64_t range_start,
                                           uint64_t range_end,
                                           retk_sidecar_result_t *out);
void retk_sidecar_result_free(retk_sidecar_result_t *result);
retk_status_t retk_sidecar_session_open(retk_sidecar_client_t *client,
                                        int *protocol_version,
                                        char *engine, size_t cap);

/* Byte stream under the JSONL transport. A real AF_UNIX socket and an
   in-memory test stream both implement this shape. */
typedef struct {
    retk_status_t (*send)(void *user, const char *bytes, size_t len,
                          uint32_t timeout_ms);
    retk_status_t (*recv_line)(void *user, char *line, size_t cap,
                               uint32_t timeout_ms);
    retk_status_t (*cancel)(void *user);
    void (*close)(void *user);
} retk_byte_stream_t;

retk_status_t retk_stream_transport_create(const retk_byte_stream_t *stream,
                                           void *user,
                                           retk_sidecar_transport_t *out,
                                           void **out_transport_user);
void retk_stream_transport_destroy(void *transport_user);
retk_status_t retk_unix_transport_create(const char *path, uint32_t timeout_ms,
                                         retk_sidecar_transport_t *out,
                                         void **out_transport_user,
                                         void **out_stream);

typedef enum {
    RETK_SIDECAR_STOPPED = 0,
    RETK_SIDECAR_STARTING,
    RETK_SIDECAR_READY,
    RETK_SIDECAR_BUSY,
    RETK_SIDECAR_FAILED
} retk_sidecar_state_t;

#define RETK_SIDECAR_MAX_FAILURES 5u
#define RETK_SIDECAR_BASE_BACKOFF_MS 50u
#define RETK_SIDECAR_MAX_BACKOFF_MS 4000u

typedef struct {
    retk_sidecar_client_t *client;
    retk_sidecar_state_t state;
    uint32_t failures;
    uint64_t retry_at_ms;
    uint32_t backoff_ms;
    int protocol_version;
    char engine[64];
} retk_sidecar_session_t;

retk_status_t retk_sidecar_session_init(retk_sidecar_session_t *session,
                                        retk_sidecar_client_t *client);
retk_status_t retk_sidecar_session_open_now(retk_sidecar_session_t *session,
                                            uint64_t now_ms);
retk_status_t retk_sidecar_session_decompile(retk_sidecar_session_t *session,
                                             const char *binary_id,
                                             uint64_t address,
                                             retk_sidecar_result_t *out,
                                             uint64_t now_ms);
retk_status_t retk_sidecar_session_decompile_range(
    retk_sidecar_session_t *session, const char *binary_id, uint64_t address,
    uint64_t range_start, uint64_t range_end, retk_sidecar_result_t *out,
    uint64_t now_ms);
retk_status_t retk_sidecar_session_tick(retk_sidecar_session_t *session,
                                        uint64_t now_ms);
void retk_sidecar_session_close(retk_sidecar_session_t *session);

/* ir_to_sidecar.c */
retk_status_t retk_ir_to_sidecar_bytes(const retk_insn_t *insns, size_t count,
                                       uint8_t *out, size_t cap, size_t *used);
const char *retk_arch_name_for_sidecar(retk_arch_t arch);

/* pseudocode.c */
retk_status_t retk_pseudocode_annotate(const retk_sidecar_result_t *result,
                                       char *buf, size_t cap, size_t *used);

#endif /* RETK_DECOMPILER_INTERNAL_H */
