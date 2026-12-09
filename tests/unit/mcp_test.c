/* SPDX-License-Identifier: Apache-2.0 */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define RETK_TEST_PID ((long)_getpid())
#else
#include <sys/stat.h>
#include <unistd.h>
#define RETK_TEST_PID ((long)getpid())
#endif

#include "core/json_parse.h"
#include "mcp/mcp.h"
#include "retk/retk.h"
#include "test.h"

#define RETK_TEST_PATH 1024u

static retk_json_value_t *roundtrip(retk_context_t *ctx, const char *message)
{
    char *response = NULL;
    retk_json_value_t *root = NULL;

    if (retk_mcp_handle_message(ctx, message, strlen(message), &response) !=
            RETK_OK ||
        response == NULL) {
        free(response);
        return NULL;
    }
    if (retk_json_parse(response, strlen(response), &root) != RETK_OK) {
        free(response);
        return NULL;
    }
    free(response);
    return root;
}

static int test_initialize(retk_context_t *ctx)
{
    retk_json_value_t *root = roundtrip(
        ctx,
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\","
        "\"params\":{\"protocolVersion\":\"2025-03-26\","
        "\"capabilities\":{},\"clientInfo\":{\"name\":\"test\","
        "\"version\":\"1.0\"}}}");
    const retk_json_value_t *result;
    const retk_json_value_t *info;

    RETK_REQUIRE(root != NULL);
    result = retk_json_get_member(root, "result");
    RETK_REQUIRE(result != NULL);
    RETK_CHECK(strcmp(retk_json_member_string(result, "protocolVersion"),
                      "2025-03-26") == 0);
    info = retk_json_get_member(result, "serverInfo");
    RETK_CHECK(strcmp(retk_json_member_string(info, "name"), "retk") == 0);
    retk_json_free(root);
    return 0;
}

static int test_tools(retk_context_t *ctx)
{
    retk_json_value_t *root = roundtrip(
        ctx,
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
    const retk_json_value_t *result;
    const retk_json_value_t *tools;

    RETK_REQUIRE(root != NULL);
    result = retk_json_get_member(root, "result");
    tools = retk_json_get_member(result, "tools");
    RETK_CHECK(retk_json_value_count(tools) == retk_mcp_tool_count());
    RETK_CHECK(retk_json_value_count(tools) >= 8u);
    {
        size_t i;
        int found = 0;

        for (i = 0u; i < retk_json_value_count(tools); ++i) {
            const char *name = retk_json_member_string(
                retk_json_value_at(tools, i), "name");

            if (name != NULL && strcmp(name, "retk_analyze") == 0) {
                found = 1;
            }
        }
        RETK_CHECK(found == 1);
    }
    retk_json_free(root);

    root = roundtrip(
        ctx,
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"retk_capabilities\",\"arguments\":{}}}");
    RETK_REQUIRE(root != NULL);
    result = retk_json_get_member(root, "result");
    RETK_REQUIRE(result != NULL);
    {
        const retk_json_value_t *structured =
            retk_json_get_member(result, "structuredContent");
        const retk_json_value_t *features =
            retk_json_get_member(structured, "features");
        int flag = 0;

        RETK_REQUIRE(features != NULL);
        RETK_CHECK(retk_json_member_bool(features, "loader", &flag) == 0 &&
                   flag == 1);
        RETK_CHECK(retk_json_member_bool(features, "mcp", &flag) == 0 &&
                   flag == 1);
    }
    retk_json_free(root);

    root = roundtrip(
        ctx,
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"nope\",\"arguments\":{}}}");
    RETK_REQUIRE(root != NULL);
    {
        const retk_json_value_t *error = retk_json_get_member(root, "error");
        int64_t code = 0;

        RETK_REQUIRE(error != NULL);
        RETK_CHECK(retk_json_member_int(error, "code", &code) == 0 &&
                   code == -32602);
    }
    retk_json_free(root);

    root = roundtrip(ctx,
                     "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"nope\"}");
    RETK_REQUIRE(root != NULL);
    {
        const retk_json_value_t *error = retk_json_get_member(root, "error");
        int64_t code = 0;

        RETK_REQUIRE(error != NULL);
        RETK_CHECK(retk_json_member_int(error, "code", &code) == 0 &&
                   code == -32601);
    }
    retk_json_free(root);
    return 0;
}

static int test_protocol_edges(retk_context_t *ctx)
{
    char *response = (char *)0x1;
    const char *notification =
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";

    RETK_CHECK(retk_mcp_handle_message(ctx, notification,
                                       strlen(notification), &response) ==
               RETK_OK);
    RETK_CHECK(response == NULL);

    response = NULL;
    RETK_CHECK(retk_mcp_handle_message(ctx, "{oops", 5u, &response) ==
               RETK_OK);
    RETK_REQUIRE(response != NULL);
    {
        retk_json_value_t *root = NULL;
        const retk_json_value_t *error;
        int64_t code = 0;

        RETK_REQUIRE(retk_json_parse(response, strlen(response), &root) ==
                     RETK_OK);
        error = retk_json_get_member(root, "error");
        RETK_REQUIRE(error != NULL);
        RETK_CHECK(retk_json_member_int(error, "code", &code) == 0 &&
                   code == -32700);
        retk_json_free(root);
    }
    free(response);

    {
        retk_json_value_t *root = roundtrip(
            ctx,
            "[{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"ping\"},"
            "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"ping\"}]");

        RETK_REQUIRE(root != NULL);
        RETK_CHECK(retk_json_value_type(root) == RETK_JSON_ARRAY);
        RETK_CHECK(retk_json_value_count(root) == 2u);
        retk_json_free(root);
    }
    return 0;
}

/* --------------------------------------------------------------- install */

static int current_dir(char *out, size_t cap)
{
#ifdef _WIN32
    return _getcwd(out, (int)cap) != NULL ? 0 : -1;
#else
    return getcwd(out, cap) != NULL ? 0 : -1;
#endif
}

static void set_home(const char *home)
{
#ifdef _WIN32
    (void)_putenv_s("USERPROFILE", home);
    (void)_putenv_s("HOME", home);
#else
    (void)setenv("HOME", home, 1);
#endif
}

static int make_dir(const char *path)
{
#ifdef _WIN32
    return _mkdir(path) == 0 ? 0 : -1;
#else
    return mkdir(path, 0755) == 0 ? 0 : -1;
#endif
}

static int write_text(const char *path, const char *text)
{
    FILE *file = fopen(path, "wb");

    if (file == NULL) {
        return -1;
    }
    if (fwrite(text, 1u, strlen(text), file) != strlen(text)) {
        (void)fclose(file);
        return -1;
    }
    return fclose(file) == 0 ? 0 : -1;
}

static char *read_text(const char *path)
{
    FILE *file = fopen(path, "rb");
    char *buffer;
    long length;

    if (file == NULL) {
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        (void)fclose(file);
        return NULL;
    }
    length = ftell(file);
    if (length < 0 || fseek(file, 0, SEEK_SET) != 0) {
        (void)fclose(file);
        return NULL;
    }
    buffer = (char *)malloc((size_t)length + 1u);
    if (buffer == NULL) {
        (void)fclose(file);
        return NULL;
    }
    if (fread(buffer, 1u, (size_t)length, file) != (size_t)length) {
        free(buffer);
        (void)fclose(file);
        return NULL;
    }
    buffer[length] = '\0';
    (void)fclose(file);
    return buffer;
}

static int test_install(const char *home)
{
    const retk_mcp_client_t *opencode = retk_mcp_client_find("opencode");
    const retk_mcp_client_t *cursor = retk_mcp_client_find("cursor");
    const retk_mcp_client_t *continued = retk_mcp_client_find("continue");
    char config[RETK_TEST_PATH];
    char report[512];
    int changed = 0;
    const char *exe = "C:\\tools\\retk.exe";

    RETK_REQUIRE(opencode != NULL && cursor != NULL && continued != NULL);
    RETK_REQUIRE(retk_mcp_client_config_path(opencode, 1, config,
                                             sizeof(config)) == RETK_OK);
    RETK_CHECK(strncmp(config, home, strlen(home)) == 0);

    RETK_REQUIRE(retk_mcp_install_client(opencode, exe, 1, 0, report,
                                         sizeof(report), &changed) ==
                 RETK_OK);
    RETK_CHECK(changed == 1);
    RETK_CHECK(strncmp(report, "installed", 9u) == 0);
    RETK_CHECK(retk_mcp_client_installed(opencode, 1) == 1);
    RETK_CHECK(retk_mcp_client_detected(opencode) == 1);

    /* An unrelated key set by the user survives a reinstall. */
    RETK_REQUIRE(write_text(config,
                            "{\"theme\":\"dark\",\"mcp\":{\"servers\":"
                            "{\"retk\":{}}}}") == 0);
    RETK_REQUIRE(retk_mcp_install_client(opencode, exe, 1, 0, report,
                                         sizeof(report), &changed) ==
                 RETK_OK);
    RETK_CHECK(changed == 1);
    {
        char *text = read_text(config);
        retk_json_value_t *root = NULL;

        RETK_REQUIRE(text != NULL);
        RETK_REQUIRE(retk_json_parse(text, strlen(text), &root) == RETK_OK);
        RETK_CHECK(strcmp(retk_json_member_string(root, "theme"), "dark") ==
                   0);
        {
            const retk_json_value_t *mcp =
                retk_json_get_member(root, "mcp");
            const retk_json_value_t *servers =
                retk_json_get_member(mcp, "servers");
            const retk_json_value_t *entry =
                retk_json_get_member(servers, "retk");
            const retk_json_value_t *command =
                retk_json_get_member(entry, "command");

            RETK_REQUIRE(command != NULL);
            RETK_CHECK(retk_json_value_count(command) == 3u);
            RETK_CHECK(strcmp(retk_json_value_string(
                                  retk_json_value_at(command, 0)),
                              exe) == 0);
        }
        retk_json_free(root);
        free(text);
    }

    RETK_REQUIRE(retk_mcp_install_client(opencode, exe, 1, 0, report,
                                         sizeof(report), &changed) ==
                 RETK_OK);
    RETK_CHECK(changed == 0);
    RETK_CHECK(strncmp(report, "unchanged", 9u) == 0);

    /* Invalid JSON is refused and left untouched. */
    RETK_REQUIRE(retk_mcp_client_config_path(cursor, 1, config,
                                             sizeof(config)) == RETK_OK);
    RETK_REQUIRE(retk_mcp_install_client(cursor, exe, 1, 0, report,
                                         sizeof(report), &changed) ==
                 RETK_OK);
    RETK_REQUIRE(write_text(config, "{oops") == 0);
    RETK_CHECK(retk_mcp_install_client(cursor, exe, 1, 0, report,
                                       sizeof(report), &changed) ==
               RETK_E_FORMAT);
    RETK_CHECK(changed == 0);
    {
        char *text = read_text(config);

        RETK_REQUIRE(text != NULL);
        RETK_CHECK(strcmp(text, "{oops") == 0);
        free(text);
    }

    /* Continue stores servers in an array keyed by name. */
    RETK_REQUIRE(retk_mcp_client_config_path(continued, 1, config,
                                             sizeof(config)) == RETK_OK);
    RETK_REQUIRE(retk_mcp_install_client(continued, exe, 1, 0, report,
                                         sizeof(report), &changed) ==
                 RETK_OK);
    RETK_CHECK(changed == 1);
    RETK_CHECK(retk_mcp_client_installed(continued, 1) == 1);
    {
        char *text = read_text(config);
        retk_json_value_t *root = NULL;

        RETK_REQUIRE(text != NULL);
        RETK_REQUIRE(retk_json_parse(text, strlen(text), &root) == RETK_OK);
        {
            const retk_json_value_t *experimental =
                retk_json_get_member(root, "experimental");
            const retk_json_value_t *list = retk_json_get_member(
                experimental, "modelContextProtocolServers");

            RETK_REQUIRE(list != NULL);
            RETK_CHECK(retk_json_value_count(list) == 1u);
            RETK_CHECK(strcmp(retk_json_member_string(
                                  retk_json_value_at(list, 0), "name"),
                              "retk") == 0);
        }
        retk_json_free(root);
        free(text);
    }
    RETK_REQUIRE(retk_mcp_install_client(continued, exe, 1, 0, report,
                                         sizeof(report), &changed) ==
                 RETK_OK);
    RETK_CHECK(changed == 0);

    /* Project scope points at the relative config file. */
    {
        char project[RETK_TEST_PATH];

        RETK_REQUIRE(retk_mcp_client_config_path(opencode, 0, project,
                                                 sizeof(project)) ==
                     RETK_OK);
        RETK_CHECK(strcmp(project, "opencode.json") == 0);
    }

    (void)remove("opencode.json");
    return 0;
}

int main(void)
{
    retk_config_t config;
    retk_context_t *ctx = NULL;
    char cwd[RETK_TEST_PATH];
    /* cwd can use the whole buffer; the suffix needs its own headroom so
       GCC's -Wformat-truncation proof holds at -Werror. */
    char home[RETK_TEST_PATH + 128u];
    int home_len;

    RETK_REQUIRE(current_dir(cwd, sizeof(cwd)) == 0);
    home_len = snprintf(home, sizeof(home), "%s/mcp_test_home_%ld", cwd,
                        RETK_TEST_PID);
    RETK_REQUIRE(home_len > 0 && (size_t)home_len < sizeof(home));
    (void)make_dir(home);
    set_home(home);

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    RETK_REQUIRE(retk_initialize(&config, &ctx) == RETK_OK);

    if (test_initialize(ctx) != 0 || test_tools(ctx) != 0 ||
        test_protocol_edges(ctx) != 0 || test_install(home) != 0) {
        retk_shutdown(ctx);
        return 1;
    }

    retk_shutdown(ctx);
    RETK_TEST_END();
}
