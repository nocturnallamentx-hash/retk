#include "plugins/internal/plugin_internal.h"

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

static int init_calls[4];
static int shutdown_calls[4];
static int call_count;

static retk_status_t init_one(retk_context_t *ctx)
{
    (void)ctx;
    init_calls[call_count++] = 1;
    return RETK_OK;
}

static void done_one(void)
{
    shutdown_calls[call_count++] = 1;
}

static retk_status_t init_fail(retk_context_t *ctx)
{
    (void)ctx;
    return RETK_E_STATE;
}

int main(void)
{
    retk_extension_t ext = { RETK_EXT_ANALYZER, "test-analyzer", (void *)1 };
    retk_plugin_descriptor_t good = {
        RETK_PLUGIN_ABI_VERSION, "alpha", "1.0", init_one, done_one, &ext, 1u
    };
    retk_plugin_descriptor_t bad_version = good;
    retk_plugin_descriptor_t no_init = good;
    retk_plugin_descriptor_t second = {
        RETK_PLUGIN_ABI_VERSION, "beta", "2.0", init_one, done_one, NULL, 0u
    };
    retk_plugin_descriptor_t failing = {
        RETK_PLUGIN_ABI_VERSION, "bad", "1.0", init_fail, done_one, NULL, 0u
    };
    const char *const dirs[1] = { "/trusted" };
    retk_plugin_host_t host;
    char path[RETK_PLUGIN_PATH_MAX];
    char list[1024];
    size_t used = 0;
    char resolved[RETK_PLUGIN_PATH_MAX];

    CHECK(retk_plugin_abi_validate(&good) == RETK_OK);
    bad_version.abi_version = 99u;
    CHECK(retk_plugin_abi_validate(&bad_version) == RETK_E_UNSUPPORTED);
    no_init.initialize = NULL;
    CHECK(retk_plugin_abi_validate(&no_init) == RETK_E_FORMAT);
    CHECK(retk_plugin_abi_validate(NULL) == RETK_E_INVALID_ARGUMENT);

    CHECK(retk_plugin_resolve_path("/trusted/alpha.so", dirs, 1u,
                                   resolved, sizeof(resolved)) == RETK_OK);
    CHECK(strcmp(resolved, "/trusted/alpha.so") == 0);
    CHECK(retk_plugin_resolve_path("/tmp/alpha.so", dirs, 1u,
                                   resolved, sizeof(resolved)) ==
          RETK_E_PERMISSION);
    CHECK(retk_plugin_resolve_path("/trusted/../alpha.so", dirs, 1u,
                                   resolved, sizeof(resolved)) ==
          RETK_E_PERMISSION);

    CHECK(retk_plugin_host_init(&host) == RETK_OK);
    snprintf(path, sizeof(path), "/trusted/alpha.so");
    CHECK(retk_plugin_host_add(&host, &good, NULL, path, NULL) == RETK_OK);
    CHECK(host.count == 1u && init_calls[0] == 1);
    snprintf(path, sizeof(path), "/trusted/beta.so");
    CHECK(retk_plugin_host_add(&host, &second, NULL, path, NULL) == RETK_OK);
    snprintf(path, sizeof(path), "/trusted/bad.so");
    CHECK(retk_plugin_host_add(&host, &failing, NULL, path, NULL) ==
          RETK_E_STATE);
    CHECK(host.count == 2u);

    CHECK(retk_plugin_host_list(&host, list, sizeof(list), &used) == RETK_OK);
    CHECK(used > 0u && strstr(list, "\"name\":\"alpha\"") != NULL);
    CHECK(strstr(list, "\"extensions\":1") != NULL);
    CHECK(retk_plugin_host_list(&host, list, 8u, &used) ==
          RETK_E_OUT_OF_MEMORY);

    CHECK(retk_plugin_host_load(&host, NULL, "/tmp/evil.so", dirs, 1u) ==
          RETK_E_PERMISSION);
    CHECK(retk_plugin_host_load(&host, NULL, "/trusted/missing.so", dirs,
                                1u) == RETK_E_IO);
    CHECK(host.count == 2u);

    call_count = 0;
    retk_plugin_host_shutdown(&host);
    CHECK(host.count == 0u);
    CHECK(shutdown_calls[0] == 1 && shutdown_calls[1] == 1);

    puts("plugin_test: ok");
    return 0;
}
