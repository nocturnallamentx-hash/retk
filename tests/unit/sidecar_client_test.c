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
    char requests[4][1024];
    int request_count;
    char responses[4][4096];
    int response_count;
    int next_response;
    retk_status_t read_status;
    int cancel_on_read;
    retk_sidecar_client_t *client;
    int cancelled;
    uint32_t last_timeout;
} fake_t;

static retk_status_t fake_write(void *user, const char *line, size_t len)
{
    fake_t *f = (fake_t *)user;

    if (f->request_count >= 4 || len >= sizeof(f->requests[0])) {
        return RETK_E_IO;
    }
    memcpy(f->requests[f->request_count], line, len + 1u);
    ++f->request_count;
    return RETK_OK;
}

static retk_status_t fake_read(void *user, char *line, size_t cap,
                               uint32_t timeout_ms)
{
    fake_t *f = (fake_t *)user;

    f->last_timeout = timeout_ms;
    if (f->cancel_on_read) {
        (void)retk_sidecar_cancel(f->client);
    }
    if (f->read_status != RETK_OK) {
        return f->read_status;
    }
    if (f->next_response >= f->response_count) {
        return RETK_E_TIMEOUT;
    }
    if (strlen(f->responses[f->next_response]) >= cap) {
        return RETK_E_IO;
    }
    strcpy(line, f->responses[f->next_response++]);
    return RETK_OK;
}

static retk_status_t fake_cancel(void *user)
{
    ((fake_t *)user)->cancelled = 1;
    return RETK_OK;
}

static void add_response(fake_t *f, const char *text)
{
    if (f->response_count < 4) {
        snprintf(f->responses[f->response_count],
                 sizeof(f->responses[0]), "%s", text);
        ++f->response_count;
    }
}

int main(void)
{
    retk_sidecar_transport_t transport = { fake_write, fake_read, fake_cancel };
    fake_t f;
    retk_sidecar_client_t *c = NULL;
    retk_sidecar_result_t result;
    char annotated[2048];
    size_t used = 0;
    uint8_t bytes[32];
    const uint8_t raw0[3] = { 0x55, 0x48, 0x89 };
    const uint8_t raw1[2] = { 0xe5, 0xcc };
    retk_insn_t ir[2];
    retk_status_t st;

    memset(&f, 0, sizeof(f));
    CHECK(retk_sidecar_create(&transport, &f, 500u, &c) == RETK_OK);
    f.client = c;
    add_response(&f,
        "{\"v\":1,\"id\":null,\"event\":\"analysis.progress\","
        "\"params\":{\"percent\":63}}\n");
    add_response(&f,
        "{\"v\":1,\"id\":1,\"result\":{\"address\":\"0x401200\","
        "\"name\":\"FUN_00401200\",\"engine\":\"ghidra-pyghidra\","
        "\"confidence\":0.9,\"pseudocode\":\"undefined8 FUN(...)\\n"
        "{ return 1; }\"}}\n");

    st = retk_sidecar_decompile(c, "sha256:ab12", 0x401200u, &result);
    CHECK(st == RETK_OK);
    CHECK(f.request_count == 1);
    CHECK(strstr(f.requests[0], "\"method\":\"decompile.function\"") != NULL);
    CHECK(strstr(f.requests[0], "\"address\":\"0x401200\"") != NULL);
    CHECK(f.last_timeout == 500u);
    CHECK(result.pseudocode != NULL &&
          strstr(result.pseudocode, "return 1") != NULL);
    CHECK(result.name != NULL && strcmp(result.name, "FUN_00401200") == 0);
    CHECK(result.engine != NULL &&
          strcmp(result.engine, "ghidra-pyghidra") == 0);
    CHECK(result.confidence > 0.89 && result.confidence < 0.91);
    CHECK(result.address == 0x401200u);
    CHECK(retk_pseudocode_annotate(&result, annotated, sizeof(annotated),
                                   &used) == RETK_OK);
    CHECK(strstr(annotated, "origin:ghidra-pyghidra") != NULL);
    CHECK(strstr(annotated, "confidence:0.90") != NULL);
    retk_sidecar_result_free(&result);
    CHECK(result.pseudocode == NULL);

    memset(&f, 0, sizeof(f));
    f.client = c;
    add_response(&f,
        "{\"v\":1,\"id\":2,\"result\":{\"address\":\"0x401220\","
        "\"name\":\"FUN_00401220\",\"engine\":\"retdec-range\","
        "\"confidence\":0.4,\"pseudocode\":\"return 2;\"}}\n");
    CHECK(retk_sidecar_decompile_range(c, "sha256:ab12", 0x401220u,
                                       0x401200u, 0x401350u, &result) ==
          RETK_OK);
    CHECK(strstr(f.requests[0], "\"range\":{\"start\":\"0x401200\","
                                  "\"end\":\"0x401350\"}") != NULL);
    CHECK(result.has_range == 1 && result.range_start == 0x401200u &&
          result.range_end == 0x401350u);
    CHECK(result.engine != NULL && strcmp(result.engine, "retdec-range") == 0);
    retk_sidecar_result_free(&result);
    CHECK(retk_sidecar_decompile_range(c, "sha256:ab12", 0x401220u,
                                       0x401350u, 0x401200u, &result) ==
          RETK_E_INVALID_ARGUMENT);
    CHECK(result.pseudocode == NULL && result.has_range == 0);

    memset(&result, 0, sizeof(result));
    memset(&f, 0, sizeof(f));
    f.client = c;
    add_response(&f,
        "{\"v\":1,\"id\":3,\"error\":{\"code\":\"RETK_E_NOT_FOUND\","
        "\"message\":\"function not analyzed\"}}\n");
    CHECK(retk_sidecar_decompile(c, "sha256:ab12", 0x401300u, &result) ==
          RETK_E_NOT_FOUND);
    CHECK(result.pseudocode == NULL && result.name == NULL);

    memset(&f, 0, sizeof(f));
    f.client = c;
    f.read_status = RETK_E_TIMEOUT;
    CHECK(retk_sidecar_decompile(c, "sha256:ab12", 0x401300u, &result) ==
          RETK_E_TIMEOUT);
    CHECK(result.pseudocode == NULL);

    memset(&f, 0, sizeof(f));
    f.client = c;
    f.cancel_on_read = 1;
    add_response(&f, "{\"v\":1,\"id\":4,\"result\":{}}\n");
    CHECK(retk_sidecar_decompile(c, "sha256:ab12", 0x401300u, &result) ==
          RETK_E_CANCELLED);
    CHECK(f.cancelled == 1 && result.pseudocode == NULL);
    retk_sidecar_destroy(c);

    memset(ir, 0, sizeof(ir));
    ir[0].address = 0x1000u;
    ir[0].size = 3u;
    memcpy(ir[0].raw, raw0, sizeof(raw0));
    ir[1].address = 0x1003u;
    ir[1].size = 2u;
    memcpy(ir[1].raw, raw1, sizeof(raw1));
    CHECK(retk_ir_to_sidecar_bytes(ir, 2u, bytes, sizeof(bytes), &used) ==
          RETK_OK);
    CHECK(used == 5u && bytes[0] == 0x55u && bytes[3] == 0xe5u &&
          bytes[4] == 0xccu);
    ir[1].address = 0x1004u;
    CHECK(retk_ir_to_sidecar_bytes(ir, 2u, bytes, sizeof(bytes), &used) ==
          RETK_E_STATE);
    CHECK(strcmp(retk_arch_name_for_sidecar(RETK_ARCH_X86_64), "x86_64") == 0);
    CHECK(strcmp(retk_arch_name_for_sidecar(RETK_ARCH_ARM64), "aarch64") == 0);
    CHECK(retk_arch_name_for_sidecar(RETK_ARCH_UNKNOWN) == NULL);

    puts("sidecar_client_test: ok");
    return 0;
}
