#include "agent/internal/agent_internal.h"

#include <stdio.h>
#include <string.h>

#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__);      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

int main(void)
{
    retk_config_t config;
    retk_context_t *ctx = NULL;
    retk_binary_t *binary = NULL;
    char buffer[16384];
    size_t used = 0;
    retk_status_t st;

    memset(&config, 0, sizeof(config));
    config.struct_size = sizeof(config);
    CHECK(retk_initialize(&config, &ctx) == RETK_OK);
    CHECK(retk_disasm_available() == 1);
    st = retk_binary_open(ctx, "tests/fixtures/elf/mini.elf", &binary);
    CHECK(st == RETK_OK);

    st = retk_lane_b_analyze_json(ctx, binary, 0u, 32u, buffer,
                                  sizeof(buffer), &used);
    CHECK(st == RETK_OK);
    CHECK(used > 0u && buffer[used - 1u] == '\n');
    CHECK(strstr(buffer, "{\"phase\":\"done\",\"ready\":true") != NULL);
    CHECK(strstr(buffer, "\"findings\":[") != NULL);
    CHECK(strstr(buffer, "\"related_functions\":[2]") != NULL);
    CHECK(strstr(buffer, "\"type\":\"function\"") != NULL);
    CHECK(strstr(buffer, "\"type\":\"xref\"") != NULL);
    CHECK(strstr(buffer, "\"type\":\"branch\"") != NULL);
    CHECK(strstr(buffer, "\"confidence\":") != NULL);
    CHECK(strstr(buffer, "\"evidence\":[") != NULL);
    CHECK(strstr(buffer, "\"budget\":{\"steps\":") != NULL);

    CHECK(retk_lane_b_analyze_json(ctx, NULL, 0u, 1u, buffer,
                                   sizeof(buffer), &used) ==
          RETK_E_INVALID_ARGUMENT);
    CHECK(retk_lane_b_analyze_json(ctx, binary, 0u, 1u, buffer, 16u,
                                   &used) == RETK_E_OUT_OF_MEMORY);

    retk_binary_close(binary);
    retk_shutdown(ctx);
    puts("analyze_api_test: ok");
    return 0;
}
