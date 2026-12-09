/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "core/internal.h"
#include "core/json_parse.h"
#include "mcp/mcp.h"

#define RETK_MCP_PATH_MAX 1024u
#define RETK_MCP_CONFIG_MAX (4u * 1024u * 1024u)

static const retk_mcp_client_t retk_mcp_clients[] = {
    { "opencode", "OpenCode", "opencode", RETK_MCP_SHAPE_OPENCODE,
      "~/.config/opencode/opencode.json", NULL, "opencode.json" },
    { "codebuff", "Codebuff", "codebuff", RETK_MCP_SHAPE_MCPSERVERS,
      "~/.agents/mcp.json", NULL, ".agents/mcp.json" },
    { "claude", "Claude Code", "claude", RETK_MCP_SHAPE_CLAUDE,
      "~/.claude.json", NULL, ".mcp.json" },
    { "cursor", "Cursor", "cursor", RETK_MCP_SHAPE_MCPSERVERS,
      "~/.cursor/mcp.json", NULL, ".cursor/mcp.json" },
    { "windsurf", "Windsurf", "windsurf", RETK_MCP_SHAPE_MCPSERVERS,
      "~/.codeium/windsurf/mcp_config.json", NULL, NULL },
    { "gemini", "Gemini CLI", "gemini", RETK_MCP_SHAPE_MCPSERVERS,
      "~/.gemini/settings.json", NULL, NULL },
    { "vscode", "VS Code", "code", RETK_MCP_SHAPE_VSCODE,
      "~/.config/Code/User/mcp.json", "%APPDATA%/Code/User/mcp.json",
      ".vscode/mcp.json" },
    { "zed", "Zed", "zed", RETK_MCP_SHAPE_ZED,
      "~/.config/zed/settings.json", "%APPDATA%/Zed/settings.json", NULL },
    { "continue", "Continue", "cn", RETK_MCP_SHAPE_CONTINUE,
      "~/.continue/config.json", NULL, NULL },
    { "cline", "Cline", NULL, RETK_MCP_SHAPE_MCPSERVERS,
      "~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/"
      "cline_mcp_settings.json",
      "%APPDATA%/Code/User/globalStorage/saoudrizwan.claude-dev/settings/"
      "cline_mcp_settings.json",
      NULL },
};

/* ----------------------------------------------------------------- table */

size_t retk_mcp_client_count(void)
{
    return sizeof(retk_mcp_clients) / sizeof(retk_mcp_clients[0]);
}

const retk_mcp_client_t *retk_mcp_client_at(size_t index)
{
    if (index >= retk_mcp_client_count()) {
        return NULL;
    }
    return &retk_mcp_clients[index];
}

const retk_mcp_client_t *retk_mcp_client_find(const char *id)
{
    size_t i;

    if (id == NULL) {
        return NULL;
    }
    for (i = 0u; i < retk_mcp_client_count(); ++i) {
        if (strcmp(retk_mcp_clients[i].id, id) == 0) {
            return &retk_mcp_clients[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------ path utils */

static const char *home_directory(void)
{
#ifdef _WIN32
    const char *home = getenv("USERPROFILE");

    if (home != NULL && home[0] != '\0') {
        return home;
    }
    return getenv("HOME");
#else
    const char *home = getenv("HOME");

    if (home != NULL && home[0] != '\0') {
        return home;
    }
    return getenv("USERPROFILE");
#endif
}

static int path_is_sep(char c)
{
    return c == '/' || c == '\\';
}

static retk_status_t append_text(char *out, size_t cap, size_t *used,
                                 const char *text)
{
    size_t length = strlen(text);

    if (*used > cap - 1u || length > cap - 1u - *used) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "mcp: config path is too long");
        return RETK_E_INVALID_ARGUMENT;
    }
    memcpy(out + *used, text, length);
    *used += length;
    out[*used] = '\0';
    return RETK_OK;
}

static retk_status_t expand_template(const char *template_text, char *out,
                                     size_t cap)
{
    const char *cursor = template_text;
    size_t used = 0u;

    if (out == NULL || cap == 0u || template_text == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    out[0] = '\0';
    while (*cursor != '\0') {
        if (cursor == template_text && cursor[0] == '~' &&
            (cursor[1] == '\0' || path_is_sep(cursor[1]))) {
            const char *home = home_directory();

            if (home == NULL || home[0] == '\0') {
                retk_error_set(RETK_E_STATE,
                               "mcp: cannot resolve the home directory");
                return RETK_E_STATE;
            }
            if (append_text(out, cap, &used, home) != RETK_OK) {
                return RETK_E_INVALID_ARGUMENT;
            }
            cursor++;
            continue;
        }
        if (strncmp(cursor, "%APPDATA%", 9u) == 0) {
            const char *appdata = getenv("APPDATA");

            if (appdata == NULL || appdata[0] == '\0') {
                retk_error_set(RETK_E_STATE,
                               "mcp: APPDATA is not defined on this host");
                return RETK_E_STATE;
            }
            if (append_text(out, cap, &used, appdata) != RETK_OK) {
                return RETK_E_INVALID_ARGUMENT;
            }
            cursor += 9;
            continue;
        }
        if (used + 1u >= cap) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "mcp: config path is too long");
            return RETK_E_INVALID_ARGUMENT;
        }
        {
            char copied = *cursor++;

#ifdef _WIN32
            if (copied == '/') {
                copied = '\\';
            }
#endif
            out[used++] = copied;
            out[used] = '\0';
        }
    }
    return RETK_OK;
}

retk_status_t retk_mcp_client_config_path(const retk_mcp_client_t *client,
                                          int global, char *out, size_t cap)
{
    const char *template_text;

    if (client == NULL || out == NULL || cap == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (global != 0) {
#ifdef _WIN32
        template_text = client->global_path_windows != NULL
                            ? client->global_path_windows
                            : client->global_path;
#else
        template_text = client->global_path;
#endif
        return expand_template(template_text, out, cap);
    }
    if (client->project_path == NULL) {
        retk_error_set(RETK_E_UNSUPPORTED,
                       "%s has no project-scope config; use --global",
                       client->label);
        return RETK_E_UNSUPPORTED;
    }
    if (strlen(client->project_path) >= cap) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memcpy(out, client->project_path, strlen(client->project_path) + 1u);
    return RETK_OK;
}

/* ------------------------------------------------------------ filesystem */

static int file_exists(const char *path)
{
#ifdef _WIN32
    DWORD attributes = GetFileAttributesA(path);

    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0u;
#else
    struct stat info;

    return stat(path, &info) == 0 && S_ISREG(info.st_mode);
#endif
}

static int directory_exists(const char *path)
{
#ifdef _WIN32
    DWORD attributes = GetFileAttributesA(path);

    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0u;
#else
    struct stat info;

    return stat(path, &info) == 0 && S_ISDIR(info.st_mode);
#endif
}

static int make_directory(const char *path)
{
#ifdef _WIN32
    return _mkdir(path) == 0 ? 0 : -1;
#else
    return mkdir(path, 0755) == 0 ? 0 : -1;
#endif
}

static void path_parent(const char *path, char *out, size_t cap)
{
    size_t length = strlen(path);
    size_t index = length;

    while (index > 0u) {
        if (path_is_sep(path[index - 1u])) {
            break;
        }
        index--;
    }
    while (index > 0u && path_is_sep(path[index - 1u])) {
        index--;
    }
    if (index == 0u) {
        out[0] = '\0';
        return;
    }
    if (index >= cap) {
        index = cap - 1u;
    }
    memcpy(out, path, index);
    out[index] = '\0';
}

static retk_status_t ensure_parent_dirs(const char *file_path)
{
    char path[RETK_MCP_PATH_MAX];
    size_t length;
    size_t i;

    length = strlen(file_path);
    if (length == 0u || length >= sizeof(path)) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memcpy(path, file_path, length + 1u);
    for (i = 1u; i < length; ++i) {
        if (!path_is_sep(path[i])) {
            continue;
        }
        if (i == 2u && path[1] == ':') {
            continue;
        }
        {
            char saved = path[i];

            path[i] = '\0';
            if (!directory_exists(path) && make_directory(path) != 0 &&
                !directory_exists(path)) {
                retk_error_set(RETK_E_IO,
                               "mcp: cannot create directory '%s'", path);
                return RETK_E_IO;
            }
            path[i] = saved;
        }
    }
    return RETK_OK;
}

static retk_status_t read_text_file(const char *path, char **out,
                                    size_t *out_len)
{
    FILE *file;
    char *buffer;
    size_t cap = 4096u;
    size_t used = 0u;

    *out = NULL;
    *out_len = 0u;
    file = fopen(path, "rb");
    if (file == NULL) {
        if (errno == ENOENT) {
            return RETK_OK;
        }
        retk_error_set(RETK_E_IO, "mcp: cannot read '%s'", path);
        return RETK_E_IO;
    }
    buffer = (char *)malloc(cap);
    if (buffer == NULL) {
        (void)fclose(file);
        return RETK_E_OUT_OF_MEMORY;
    }
    for (;;) {
        size_t got;

        if (used == cap) {
            char *grown;
            size_t next;

            if (cap >= RETK_MCP_CONFIG_MAX) {
                free(buffer);
                (void)fclose(file);
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "mcp: '%s' exceeds the config size limit",
                               path);
                return RETK_E_INVALID_ARGUMENT;
            }
            next = cap * 2u;
            if (next > RETK_MCP_CONFIG_MAX) {
                next = RETK_MCP_CONFIG_MAX;
            }
            grown = (char *)realloc(buffer, next);
            if (grown == NULL) {
                free(buffer);
                (void)fclose(file);
                return RETK_E_OUT_OF_MEMORY;
            }
            buffer = grown;
            cap = next;
        }
        got = fread(buffer + used, 1u, cap - used, file);
        used += got;
        if (got == 0u) {
            if (ferror(file) != 0) {
                free(buffer);
                (void)fclose(file);
                retk_error_set(RETK_E_IO, "mcp: cannot read '%s'", path);
                return RETK_E_IO;
            }
            break;
        }
    }
    (void)fclose(file);
    buffer[used] = '\0';
    *out = buffer;
    *out_len = used;
    return RETK_OK;
}

static retk_status_t write_file(const char *path, const char *data,
                                size_t length)
{
    FILE *file = fopen(path, "wb");

    if (file == NULL) {
        retk_error_set(RETK_E_IO, "mcp: cannot write '%s'", path);
        return RETK_E_IO;
    }
    if (length > 0u && fwrite(data, 1u, length, file) != length) {
        (void)fclose(file);
        (void)remove(path);
        retk_error_set(RETK_E_IO, "mcp: cannot write '%s'", path);
        return RETK_E_IO;
    }
    if (fclose(file) != 0) {
        (void)remove(path);
        retk_error_set(RETK_E_IO, "mcp: cannot write '%s'", path);
        return RETK_E_IO;
    }
    return RETK_OK;
}

static retk_status_t write_atomic(const char *path, const char *data,
                                  size_t length)
{
    char temporary[RETK_MCP_PATH_MAX];
    char backup[RETK_MCP_PATH_MAX];
    char *previous = NULL;
    size_t previous_len = 0u;
    retk_status_t status;

    if (strlen(path) + 16u >= sizeof(temporary)) {
        return RETK_E_INVALID_ARGUMENT;
    }
    (void)snprintf(temporary, sizeof(temporary), "%s.retk.tmp", path);
    (void)snprintf(backup, sizeof(backup), "%s.retk.bak", path);

    status = write_file(temporary, data, length);
    if (status != RETK_OK) {
        return status;
    }
    if (file_exists(path)) {
        status = read_text_file(path, &previous, &previous_len);
        if (status != RETK_OK) {
            (void)remove(temporary);
            return status;
        }
        status = write_file(backup, previous, previous_len);
        free(previous);
        if (status != RETK_OK) {
            (void)remove(temporary);
            return status;
        }
        (void)remove(path);
    }
    if (rename(temporary, path) != 0) {
        (void)remove(temporary);
        retk_error_set(RETK_E_IO, "mcp: cannot replace '%s'", path);
        return RETK_E_IO;
    }
    return RETK_OK;
}

/* ------------------------------------------------------------- detection */

static int executable_on_path(const char *name)
{
    const char *path_env = getenv("PATH");
    const char *cursor;
#ifdef _WIN32
    static const char *const extensions[] = { "", ".exe", ".cmd", ".bat",
                                              ".com" };
#else
    static const char *const extensions[] = { "" };
#endif
    size_t ext_index;

    if (name == NULL || name[0] == '\0' || path_env == NULL) {
        return 0;
    }
    cursor = path_env;
    while (*cursor != '\0') {
        const char *end = cursor;
        char directory[RETK_MCP_PATH_MAX];
        size_t length;

#ifdef _WIN32
        while (*end != '\0' && *end != ';') {
            end++;
        }
#else
        while (*end != '\0' && *end != ':') {
            end++;
        }
#endif
        length = (size_t)(end - cursor);
        if (length >= 2u && cursor[0] == '"' && cursor[length - 1u] == '"') {
            cursor++;
            length -= 2u;
        }
        if (length > 0u && length < sizeof(directory)) {
            memcpy(directory, cursor, length);
            directory[length] = '\0';
            for (ext_index = 0u;
                 ext_index < sizeof(extensions) / sizeof(extensions[0]);
                 ++ext_index) {
                char candidate[RETK_MCP_PATH_MAX];
                int written;

                written = snprintf(candidate, sizeof(candidate), "%s%c%s%s",
                                   directory,
#ifdef _WIN32
                                   '\\',
#else
                                   '/',
#endif
                                   name, extensions[ext_index]);
                if (written > 0 &&
                    (size_t)written < sizeof(candidate) &&
                    file_exists(candidate)) {
                    return 1;
                }
            }
        }
        if (*end == '\0') {
            break;
        }
        cursor = end + 1;
    }
    return 0;
}

int retk_mcp_client_detected(const retk_mcp_client_t *client)
{
    char path[RETK_MCP_PATH_MAX];
    char parent[RETK_MCP_PATH_MAX];

    if (client == NULL) {
        return 0;
    }
    if (retk_mcp_client_config_path(client, 1, path, sizeof(path)) ==
        RETK_OK) {
        const char *home = home_directory();

        if (file_exists(path)) {
            return 1;
        }
        path_parent(path, parent, sizeof(parent));
        /*
         * A config that lives directly in the home directory (e.g.
         * ~/.claude.json) proves nothing: $HOME always exists. Only a
         * dedicated config directory counts as evidence.
         */
        if (parent[0] != '\0' && home != NULL && home[0] != '\0') {
#ifdef _WIN32
            int at_home = _stricmp(parent, home) == 0;
#else
            int at_home = strcmp(parent, home) == 0;
#endif
            if (!at_home && directory_exists(parent)) {
                return 1;
            }
        }
    }
    return executable_on_path(client->binary);
}

/* --------------------------------------------------------------- merging */

static int set_value(retk_json_value_t *object, const char *key,
                     retk_json_value_t *value)
{
    return retk_json_object_set(object, key, value) == RETK_OK ? 0 : -1;
}

static int set_string(retk_json_value_t *object, const char *key,
                      const char *text)
{
    return set_value(object, key, retk_json_new_string(text));
}

static retk_json_value_t *make_argument_array(void)
{
    retk_json_value_t *arguments = retk_json_new_array();

    if (arguments == NULL) {
        return NULL;
    }
    if (retk_json_array_push(arguments, retk_json_new_string("mcp")) !=
        RETK_OK) {
        retk_json_free(arguments);
        return NULL;
    }
    if (retk_json_array_push(arguments, retk_json_new_string("serve")) !=
        RETK_OK) {
        retk_json_free(arguments);
        return NULL;
    }
    return arguments;
}

static retk_json_value_t *make_server_value(retk_mcp_shape_t shape,
                                            const char *exe)
{
    retk_json_value_t *server = retk_json_new_object();
    retk_json_value_t *arguments = NULL;
    retk_json_value_t *command = NULL;
    retk_json_value_t *transport = NULL;
    int rc;

    if (server == NULL) {
        return NULL;
    }
    switch (shape) {
    case RETK_MCP_SHAPE_OPENCODE:
        command = retk_json_new_array();
        if (command == NULL ||
            retk_json_array_push(command, retk_json_new_string(exe)) !=
                RETK_OK ||
            retk_json_array_push(command, retk_json_new_string("mcp")) !=
                RETK_OK ||
            retk_json_array_push(command, retk_json_new_string("serve")) !=
                RETK_OK) {
            goto fail;
        }
        if (set_string(server, "type", "local") != 0) {
            goto fail;
        }
        rc = set_value(server, "command", command);
        command = NULL;
        if (rc != 0) {
            goto fail;
        }
        return server;
    case RETK_MCP_SHAPE_CLAUDE:
    case RETK_MCP_SHAPE_VSCODE:
        if (set_string(server, "type", "stdio") != 0) {
            goto fail;
        }
        /* fall through */
    case RETK_MCP_SHAPE_MCPSERVERS:
        arguments = make_argument_array();
        if (arguments == NULL || set_string(server, "command", exe) != 0) {
            goto fail;
        }
        rc = set_value(server, "args", arguments);
        arguments = NULL;
        if (rc != 0) {
            goto fail;
        }
        return server;
    case RETK_MCP_SHAPE_ZED: {
        retk_json_value_t *env = retk_json_new_object();

        command = retk_json_new_object();
        arguments = make_argument_array();
        if (command == NULL || env == NULL || arguments == NULL) {
            retk_json_free(env);
            goto fail;
        }
        if (set_string(command, "path", exe) != 0) {
            retk_json_free(env);
            goto fail;
        }
        rc = set_value(command, "args", arguments);
        arguments = NULL;
        if (rc != 0) {
            retk_json_free(env);
            goto fail;
        }
        rc = set_value(command, "env", env);
        env = NULL;
        if (rc != 0) {
            goto fail;
        }
        if (set_string(server, "source", "custom") != 0) {
            goto fail;
        }
        rc = set_value(server, "command", command);
        command = NULL;
        if (rc != 0) {
            goto fail;
        }
        return server;
    }
    case RETK_MCP_SHAPE_CONTINUE:
        transport = retk_json_new_object();
        arguments = make_argument_array();
        if (transport == NULL || arguments == NULL) {
            goto fail;
        }
        if (set_string(transport, "type", "stdio") != 0 ||
            set_string(transport, "command", exe) != 0) {
            goto fail;
        }
        rc = set_value(transport, "args", arguments);
        arguments = NULL;
        if (rc != 0) {
            goto fail;
        }
        if (set_string(server, "name", RETK_MCP_SERVER_NAME) != 0) {
            goto fail;
        }
        rc = set_value(server, "transport", transport);
        transport = NULL;
        if (rc != 0) {
            goto fail;
        }
        return server;
    default:
        goto fail;
    }

fail:
    retk_json_free(arguments);
    retk_json_free(command);
    retk_json_free(transport);
    retk_json_free(server);
    return NULL;
}

static retk_status_t apply_continue(retk_json_value_t *root,
                                    retk_json_value_t *server)
{
    retk_json_value_t *experimental =
        retk_json_get_member_mut(root, "experimental");
    retk_json_value_t *list;
    size_t count;
    size_t i;

    if (experimental == NULL ||
        retk_json_value_type(experimental) != RETK_JSON_OBJECT) {
        experimental = retk_json_new_object();
        if (experimental == NULL ||
            retk_json_object_set(root, "experimental", experimental) !=
                RETK_OK) {
            return RETK_E_OUT_OF_MEMORY;
        }
    }
    list = retk_json_get_member_mut(
        experimental, "modelContextProtocolServers");
    if (list == NULL || retk_json_value_type(list) != RETK_JSON_ARRAY) {
        list = retk_json_new_array();
        if (list == NULL ||
            retk_json_object_set(experimental,
                                 "modelContextProtocolServers",
                                 list) != RETK_OK) {
            return RETK_E_OUT_OF_MEMORY;
        }
    }
    count = retk_json_value_count(list);
    for (i = 0u; i < count; ++i) {
        const retk_json_value_t *entry = retk_json_value_at(list, i);
        const char *name = retk_json_member_string(entry, "name");

        if (name != NULL && strcmp(name, RETK_MCP_SERVER_NAME) == 0) {
            return retk_json_array_set(list, i, server);
        }
    }
    return retk_json_array_push(list, server);
}

static retk_status_t apply_json_client(retk_mcp_shape_t shape,
                                       retk_json_value_t *root,
                                       retk_json_value_t *server)
{
    static const char *const opencode_path[] = { "mcp", "servers",
                                                 RETK_MCP_SERVER_NAME };
    static const char *const servers_path[] = { "mcpServers",
                                                RETK_MCP_SERVER_NAME };
    static const char *const vscode_path[] = { "servers",
                                               RETK_MCP_SERVER_NAME };
    static const char *const zed_path[] = { "context_servers",
                                            RETK_MCP_SERVER_NAME };

    switch (shape) {
    case RETK_MCP_SHAPE_OPENCODE:
        return retk_json_object_set_path(root, opencode_path, 3u, server);
    case RETK_MCP_SHAPE_MCPSERVERS:
    case RETK_MCP_SHAPE_CLAUDE:
        return retk_json_object_set_path(root, servers_path, 2u, server);
    case RETK_MCP_SHAPE_VSCODE:
        return retk_json_object_set_path(root, vscode_path, 2u, server);
    case RETK_MCP_SHAPE_ZED:
        return retk_json_object_set_path(root, zed_path, 2u, server);
    case RETK_MCP_SHAPE_CONTINUE:
        return apply_continue(root, server);
    default:
        retk_json_free(server);
        return RETK_E_INVALID_ARGUMENT;
    }
}

static int is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static size_t trimmed_length(const char *text, size_t length)
{
    while (length > 0u && is_space(text[length - 1u])) {
        length--;
    }
    return length;
}

retk_status_t retk_mcp_install_client(const retk_mcp_client_t *client,
                                      const char *exe, int global,
                                      int dry_run, char *out, size_t cap,
                                      int *changed)
{
    char path[RETK_MCP_PATH_MAX];
    char *existing = NULL;
    size_t existing_len = 0u;
    retk_json_value_t *root = NULL;
    retk_json_value_t *server;
    char *text = NULL;
    size_t text_len = 0u;
    retk_status_t status;

    if (changed != NULL) {
        *changed = 0;
    }
    if (out != NULL && cap > 0u) {
        out[0] = '\0';
    }
    if (client == NULL || exe == NULL || exe[0] == '\0' || out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    status = retk_mcp_client_config_path(client, global, path, sizeof(path));
    if (status != RETK_OK) {
        return status;
    }
    status = read_text_file(path, &existing, &existing_len);
    if (status != RETK_OK) {
        return status;
    }
    if (existing != NULL && existing_len > 0u) {
        status = retk_json_parse(existing, existing_len, &root);
        if (status != RETK_OK) {
            (void)snprintf(out, cap,
                           "refused %s: %s is not valid JSON "
                           "(left untouched)",
                           client->label, path);
            free(existing);
            return RETK_E_FORMAT;
        }
    } else {
        root = retk_json_new_object();
        if (root == NULL) {
            free(existing);
            return RETK_E_OUT_OF_MEMORY;
        }
    }

    server = make_server_value(client->shape, exe);
    if (server == NULL) {
        retk_json_free(root);
        free(existing);
        return RETK_E_OUT_OF_MEMORY;
    }
    status = apply_json_client(client->shape, root, server);
    if (status != RETK_OK) {
        retk_json_free(root);
        free(existing);
        return status;
    }
    status = retk_json_serialize(root, 2, &text, &text_len);
    if (status != RETK_OK) {
        retk_json_free(root);
        free(existing);
        return status;
    }

    if (existing != NULL &&
        trimmed_length(existing, existing_len) == text_len &&
        memcmp(existing, text, text_len) == 0) {
        (void)snprintf(out, cap, "unchanged %s: %s", client->label, path);
        free(text);
        retk_json_free(root);
        free(existing);
        return RETK_OK;
    }
    {
        char *with_newline = (char *)realloc(text, text_len + 2u);

        if (with_newline == NULL) {
            free(text);
            retk_json_free(root);
            free(existing);
            return RETK_E_OUT_OF_MEMORY;
        }
        text = with_newline;
        text[text_len++] = '\n';
        text[text_len] = '\0';
    }
    if (dry_run != 0) {
        (void)snprintf(out, cap, "would install %s: %s", client->label,
                       path);
        if (changed != NULL) {
            *changed = 1;
        }
        free(text);
        retk_json_free(root);
        free(existing);
        return RETK_OK;
    }

    status = ensure_parent_dirs(path);
    if (status == RETK_OK) {
        status = write_atomic(path, text, text_len);
    }
    if (status == RETK_OK) {
        (void)snprintf(out, cap, "installed %s: %s", client->label, path);
        if (changed != NULL) {
            *changed = 1;
        }
    }
    free(text);
    retk_json_free(root);
    free(existing);
    return status;
}

int retk_mcp_client_installed(const retk_mcp_client_t *client, int global)
{
    char path[RETK_MCP_PATH_MAX];
    char *text = NULL;
    size_t text_len = 0u;
    retk_json_value_t *root = NULL;
    int installed = 0;

    if (client == NULL ||
        retk_mcp_client_config_path(client, global, path, sizeof(path)) !=
            RETK_OK) {
        return 0;
    }
    if (read_text_file(path, &text, &text_len) != RETK_OK ||
        text == NULL) {
        free(text);
        return 0;
    }
    if (retk_json_parse(text, text_len, &root) == RETK_OK) {
        if (client->shape == RETK_MCP_SHAPE_CONTINUE) {
            const retk_json_value_t *experimental =
                retk_json_get_member(root, "experimental");
            const retk_json_value_t *list = retk_json_get_member(
                experimental, "modelContextProtocolServers");
            size_t count = retk_json_value_count(list);
            size_t i;

            for (i = 0u; i < count; ++i) {
                const char *name = retk_json_member_string(
                    retk_json_value_at(list, i), "name");

                if (name != NULL &&
                    strcmp(name, RETK_MCP_SERVER_NAME) == 0) {
                    installed = 1;
                    break;
                }
            }
        } else {
            const retk_json_value_t *entry = NULL;

            switch (client->shape) {
            case RETK_MCP_SHAPE_OPENCODE: {
                const retk_json_value_t *mcp =
                    retk_json_get_member(root, "mcp");
                const retk_json_value_t *servers =
                    retk_json_get_member(mcp, "servers");

                entry = retk_json_get_member(servers, RETK_MCP_SERVER_NAME);
                break;
            }
            case RETK_MCP_SHAPE_MCPSERVERS:
            case RETK_MCP_SHAPE_CLAUDE:
                entry = retk_json_get_member(
                    retk_json_get_member(root, "mcpServers"),
                    RETK_MCP_SERVER_NAME);
                break;
            case RETK_MCP_SHAPE_VSCODE:
                entry = retk_json_get_member(
                    retk_json_get_member(root, "servers"),
                    RETK_MCP_SERVER_NAME);
                break;
            case RETK_MCP_SHAPE_ZED:
                entry = retk_json_get_member(
                    retk_json_get_member(root, "context_servers"),
                    RETK_MCP_SERVER_NAME);
                break;
            default:
                break;
            }
            installed = entry != NULL;
        }
    }
    retk_json_free(root);
    free(text);
    return installed;
}

retk_status_t retk_mcp_executable(char *out, size_t cap)
{
    if (out == NULL || cap < 2u) {
        return RETK_E_INVALID_ARGUMENT;
    }
#ifdef _WIN32
    {
        DWORD length = GetModuleFileNameA(NULL, out, (DWORD)cap);

        if (length == 0u || length >= (DWORD)cap) {
            retk_error_set(RETK_E_IO,
                           "mcp: cannot resolve the retk executable path");
            return RETK_E_IO;
        }
        return RETK_OK;
    }
#elif defined(__linux__)
    {
        ssize_t length = readlink("/proc/self/exe", out, cap - 1u);

        if (length <= 0 || (size_t)length >= cap) {
            retk_error_set(RETK_E_IO,
                           "mcp: cannot resolve the retk executable path");
            return RETK_E_IO;
        }
        out[length] = '\0';
        return RETK_OK;
    }
#else
    retk_error_set(RETK_E_UNSUPPORTED,
                   "mcp: executable discovery is not implemented here");
    return RETK_E_UNSUPPORTED;
#endif
}
