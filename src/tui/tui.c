#include "internal/tui_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RETK_KEY_TAB 9
#define RETK_KEY_ENTER 13
#define RETK_KEY_SLASH 47

const char *retk_tui_backend(void)
{
    return "headless";
}

retk_status_t retk_tui_init(const retk_tui_config_t *cfg, retk_tui_t **out)
{
    retk_tui_t *tui;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (cfg == NULL || cfg->struct_size != sizeof(*cfg) ||
        cfg->backend == NULL || strcmp(cfg->backend, "headless") != 0) {
        /* ncursesw backend is a separate adapter; this build is headless. */
        return RETK_E_UNSUPPORTED;
    }
    tui = (retk_tui_t *)calloc(1, sizeof(*tui));
    if (tui == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    tui->config = *cfg;
    tui->focus_index = -1;
    *out = tui;
    return RETK_OK;
}

void retk_tui_shutdown(retk_tui_t *tui)
{
    free(tui);
}

retk_status_t retk_tui_resize(retk_tui_t *tui, int cols, int rows)
{
    if (tui == NULL || cols < 20 || rows < 6 ||
        (size_t)cols > RETK_TUI_COLS || (size_t)rows > RETK_TUI_ROWS) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(tui->screen, 0, sizeof(tui->screen));
    return RETK_OK;
}

retk_status_t retk_tui_panel_create(retk_tui_t *tui, const char *title,
                                    int x, int y, int w, int h,
                                    retk_panel_t **out)
{
    retk_panel_t *panel;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (tui == NULL || title == NULL || w < 8 || h < 3 ||
        tui->panel_count >= RETK_TUI_MAX_PANELS) {
        return RETK_E_INVALID_ARGUMENT;
    }
    panel = &tui->panels[tui->panel_count++];
    memset(panel, 0, sizeof(*panel));
    (void)snprintf(panel->title, sizeof(panel->title), "%s", title);
    panel->x = x;
    panel->y = y;
    panel->w = w;
    panel->h = h;
    if (tui->focus_index < 0) {
        tui->focus_index = 0;
        panel->focused = 1;
    }
    *out = panel;
    return RETK_OK;
}

retk_status_t retk_tui_panel_set_lines(retk_panel_t *panel,
                                       const char *const *lines, size_t count)
{
    size_t i;

    if (panel == NULL || (count > 0u && lines == NULL)) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (count > RETK_TUI_LINES_PER_PANEL) {
        count = RETK_TUI_LINES_PER_PANEL;
    }
    panel->line_count = count;
    for (i = 0; i < count; ++i) {
        (void)snprintf(panel->lines[i], sizeof(panel->lines[i]), "%s",
                       lines[i]);
    }
    return RETK_OK;
}

retk_status_t retk_tui_focus_next(retk_tui_t *tui)
{
    size_t i;

    if (tui == NULL || tui->panel_count == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < tui->panel_count; ++i) {
        tui->panels[i].focused = 0;
    }
    tui->focus_index = (tui->focus_index + 1) % (int)tui->panel_count;
    tui->panels[tui->focus_index].focused = 1;
    return RETK_OK;
}

retk_status_t retk_tui_push_key(retk_tui_t *tui, int key)
{
    if (tui == NULL || tui->key_count >= RETK_TUI_KEY_QUEUE) {
        return RETK_E_INVALID_ARGUMENT;
    }
    tui->keys[tui->key_count++] = key;
    return RETK_OK;
}

static uint64_t address_from_line(const char *line)
{
    char *end = NULL;
    unsigned long long value;

    if (strncmp(line, "0x", 2) != 0) {
        return 0u;
    }
    value = strtoull(line + 2, &end, 16);
    return end == line + 2 ? 0u : (uint64_t)value;
}

retk_status_t retk_tui_step(retk_tui_t *tui)
{
    retk_panel_t *panel;
    int key;
    size_t visible;

    if (tui == NULL || tui->key_pos >= tui->key_count) {
        return RETK_E_STATE;
    }
    key = tui->keys[tui->key_pos++];
    if (key == RETK_KEY_TAB) {
        return retk_tui_focus_next(tui);
    }
    if (tui->focus_index < 0) {
        return RETK_E_STATE;
    }
    panel = &tui->panels[tui->focus_index];
    visible = panel->h > 2 ? (size_t)(panel->h - 2) : 1u;
    if (key == 'j' && panel->scroll + visible < panel->line_count) {
        ++panel->scroll;
    } else if (key == 'k' && panel->scroll > 0) {
        --panel->scroll;
    } else if (key == RETK_KEY_SLASH) {
        panel->scroll = 0;
    } else if (key == RETK_KEY_ENTER && panel->line_count > 0u) {
        tui->selected_address =
            address_from_line(panel->lines[panel->scroll]);
    }
    return RETK_OK;
}

retk_status_t retk_tui_select_address(retk_tui_t *tui, uint64_t address)
{
    if (tui == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    tui->selected_address = address;
    return RETK_OK;
}

retk_status_t retk_tui_render(retk_tui_t *tui, char *buf, size_t cap,
                              size_t *used)
{
    size_t row;
    size_t used_out = 0;

    if (used == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *used = 0;
    if (tui == NULL || buf == NULL || cap == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    buf[0] = '\0';
    memset(tui->screen, ' ', sizeof(tui->screen));
    for (row = 0; row < RETK_TUI_ROWS; ++row) {
        tui->screen[row][RETK_TUI_COLS] = '\0';
    }

    for (row = 0; row < tui->panel_count; ++row) {
        const retk_panel_t *p = &tui->panels[row];
        size_t line;
        size_t visible = p->h > 2 ? (size_t)(p->h - 2) : 1u;

        if (p->y < 0 || p->y >= (int)RETK_TUI_ROWS || p->x < 0 ||
            p->x >= (int)RETK_TUI_COLS) {
            continue;
        }
        {
            char header[RETK_TUI_LINE_MAX];
            size_t width = (size_t)p->w;

            if (width > RETK_TUI_COLS) {
                width = RETK_TUI_COLS;
            }
            (void)snprintf(header, sizeof(header), "[%s]%s",
                           p->title, p->focused ? " *" : "");
            {
                size_t available = RETK_TUI_COLS - (size_t)p->x;
                size_t len;

                if (width > available) {
                    width = available;
                }
                if (strlen(header) > width) {
                    header[width] = '\0';
                }
                len = strlen(header);
                memcpy(tui->screen[p->y] + p->x, header, len);
            }
        }
        for (line = 0; line < visible && line < p->line_count; ++line) {
            int y = p->y + 1 + (int)line;
            const char *text = p->lines[p->scroll + line];
            size_t len = strlen(text);

            if (y < 0 || y >= (int)RETK_TUI_ROWS) {
                break;
            }
            if (len > (size_t)p->w) {
                len = (size_t)p->w;
            }
            if (len > RETK_TUI_COLS - (size_t)p->x) {
                len = RETK_TUI_COLS - (size_t)p->x;
            }
            memcpy(tui->screen[y] + p->x, text, len);
        }
    }

    for (row = 0; row < RETK_TUI_ROWS; ++row) {
        size_t len = RETK_TUI_COLS;
        size_t text_len = strnlen(tui->screen[row], RETK_TUI_COLS);

        while (len > text_len && tui->screen[row][len - 1u] == ' ') {
            --len;
        }
        if (len + 1u > cap - used_out) {
            return RETK_E_OUT_OF_MEMORY;
        }
        memcpy(buf + used_out, tui->screen[row], len);
        used_out += len;
        buf[used_out++] = '\n';
        buf[used_out] = '\0';
    }
    *used = used_out;
    return RETK_OK;
}
