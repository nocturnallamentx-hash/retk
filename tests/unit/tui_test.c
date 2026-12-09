#include "tui/internal/tui_internal.h"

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

int main(void)
{
    retk_tui_config_t cfg;
    retk_tui_t *tui = NULL;
    retk_panel_t *functions = NULL;
    retk_panel_t *disasm = NULL;
    const char *lines[2] = { "0x1000 function alpha", "0x1010 function beta" };
    char *rendered;
    size_t used = 0;
    size_t size;

    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = sizeof(cfg);
    cfg.backend = "headless";
    CHECK(strcmp(retk_tui_backend(), "headless") == 0);
    CHECK(retk_tui_init(&cfg, &tui) == RETK_OK);
    CHECK(tui != NULL);
    cfg.backend = "ncurses";
    CHECK(retk_tui_init(&cfg, NULL) == RETK_E_INVALID_ARGUMENT);
    {
        retk_tui_t *other = NULL;

        CHECK(retk_tui_init(&cfg, &other) == RETK_E_UNSUPPORTED);
    }

    CHECK(retk_tui_resize(tui, 100, 30) == RETK_OK);
    CHECK(retk_tui_resize(tui, 4, 2) == RETK_E_INVALID_ARGUMENT);
    CHECK(retk_tui_panel_create(tui, "functions", 0, 0, 40, 8,
                                &functions) == RETK_OK);
    CHECK(retk_tui_panel_create(tui, "disasm", 41, 0, 40, 8,
                                &disasm) == RETK_OK);
    CHECK(functions->focused == 1 && disasm->focused == 0);
    CHECK(retk_tui_panel_set_lines(functions, lines, 2u) == RETK_OK);
    CHECK(functions->line_count == 2u);

    CHECK(retk_tui_focus_next(tui) == RETK_OK);
    CHECK(disasm->focused == 1 && functions->focused == 0);
    CHECK(retk_tui_push_key(tui, 'j') == RETK_OK);
    CHECK(retk_tui_step(tui) == RETK_OK);
    CHECK(retk_tui_push_key(tui, 13) == RETK_OK);
    CHECK(retk_tui_step(tui) == RETK_OK);
    CHECK(retk_tui_select_address(tui, 0x1000u) == RETK_OK);
    CHECK(tui->selected_address == 0x1000u);
    CHECK(retk_tui_step(tui) == RETK_E_STATE);

    size = 32u * 1024u;
    rendered = (char *)malloc(size);
    CHECK(rendered != NULL);
    CHECK(retk_tui_render(tui, rendered, size, &used) == RETK_OK);
    CHECK(used > 0u && rendered[used - 1u] == '\n');
    CHECK(strstr(rendered, "[functions]") != NULL);
    CHECK(strstr(rendered, "[disasm] *") != NULL);
    CHECK(strstr(rendered, "0x1000 function alpha") != NULL);
    CHECK(retk_tui_render(tui, rendered, 16u, &used) ==
          RETK_E_OUT_OF_MEMORY);
    free(rendered);
    retk_tui_shutdown(tui);
    puts("tui_test: ok");
    return 0;
}
