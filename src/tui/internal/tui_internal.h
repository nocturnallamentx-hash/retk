#ifndef RETK_TUI_INTERNAL_H
#define RETK_TUI_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include <retk/retk.h>

#define RETK_TUI_MAX_PANELS 16u
#define RETK_TUI_COLS 200u
#define RETK_TUI_ROWS 60u
#define RETK_TUI_TITLE_MAX 64u
#define RETK_TUI_LINE_MAX 160u
#define RETK_TUI_LINES_PER_PANEL 32u
#define RETK_TUI_KEY_QUEUE 64u

typedef struct {
    char title[RETK_TUI_TITLE_MAX];
    int x;
    int y;
    int w;
    int h;
    int focused;
    int scroll;
    char lines[RETK_TUI_LINES_PER_PANEL][RETK_TUI_LINE_MAX];
    size_t line_count;
} retk_panel_t;

typedef struct {
    uint32_t struct_size;
    int color;
    int mouse;
    const char *backend;
} retk_tui_config_t;

typedef struct {
    retk_tui_config_t config;
    retk_panel_t panels[RETK_TUI_MAX_PANELS];
    size_t panel_count;
    int focus_index;
    uint64_t selected_address;
    int keys[RETK_TUI_KEY_QUEUE];
    size_t key_count;
    size_t key_pos;
    char screen[RETK_TUI_ROWS][RETK_TUI_COLS + 1u];
} retk_tui_t;

retk_status_t retk_tui_init(const retk_tui_config_t *cfg, retk_tui_t **out);
void retk_tui_shutdown(retk_tui_t *tui);
retk_status_t retk_tui_resize(retk_tui_t *tui, int cols, int rows);
retk_status_t retk_tui_panel_create(retk_tui_t *tui, const char *title,
                                    int x, int y, int w, int h,
                                    retk_panel_t **out);
retk_status_t retk_tui_panel_set_lines(retk_panel_t *panel,
                                       const char *const *lines, size_t count);
retk_status_t retk_tui_focus_next(retk_tui_t *tui);
retk_status_t retk_tui_push_key(retk_tui_t *tui, int key);
retk_status_t retk_tui_step(retk_tui_t *tui);
retk_status_t retk_tui_select_address(retk_tui_t *tui, uint64_t address);
retk_status_t retk_tui_render(retk_tui_t *tui, char *buf, size_t cap,
                              size_t *used);
const char *retk_tui_backend(void);

#endif /* RETK_TUI_INTERNAL_H */
