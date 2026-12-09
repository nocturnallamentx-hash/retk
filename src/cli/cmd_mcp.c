/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/cli.h"
#include "core/internal.h"
#include "core/json_writer.h"
#include "mcp/mcp.h"

#define RETK_MCP_CLI_RESULTS 32u
#define RETK_MCP_CLI_REPORT 512u
#define RETK_MCP_CLI_PATH 1024u
#define RETK_MCP_CLI_JSON (128u * 1024u)

typedef struct {
    const retk_mcp_client_t *client;
    char   path[RETK_MCP_CLI_PATH];
    char   report[RETK_MCP_CLI_REPORT];
    int    detected;
    int    installed;
    int    changed;
    int    failed;
} retk_mcp_cli_result_t;

typedef struct {
    const char *client_id;
    const char *executable;
    int         scope_global;
    int         dry_run;
    int         json;
    int         all;
} retk_mcp_cli_options_t;

static int parse_options(int argc, char **argv, retk_mcp_cli_options_t *options)
{
    int arg = 0;

    memset(options, 0, sizeof(*options));
    options->scope_global = 1;
    while (arg < argc) {
        const char *token = argv[arg];

        if (strcmp(token, "--client") == 0) {
            if (arg + 1 >= argc || argv[arg + 1][0] == '\0') {
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "--client expects a client id");
                return -1;
            }
            options->client_id = argv[arg + 1];
            arg += 2;
            continue;
        }
        if (strcmp(token, "--exec") == 0) {
            if (arg + 1 >= argc || argv[arg + 1][0] == '\0') {
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "--exec expects an executable path");
                return -1;
            }
            options->executable = argv[arg + 1];
            arg += 2;
            continue;
        }
        if (strcmp(token, "--global") == 0) {
            options->scope_global = 1;
            arg++;
            continue;
        }
        if (strcmp(token, "--local") == 0) {
            options->scope_global = 0;
            arg++;
            continue;
        }
        if (strcmp(token, "--dry-run") == 0) {
            options->dry_run = 1;
            arg++;
            continue;
        }
        if (strcmp(token, "--json") == 0) {
            options->json = 1;
            arg++;
            continue;
        }
        if (strcmp(token, "--all") == 0) {
            options->all = 1;
            arg++;
            continue;
        }
        retk_error_set(RETK_E_INVALID_ARGUMENT, "unknown option '%s'", token);
        return -1;
    }
    if (options->client_id != NULL &&
        retk_mcp_client_find(options->client_id) == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "unknown client '%s' (try: retk mcp status)",
                       options->client_id);
        return -1;
    }
    return 0;
}

static int resolve_executable(const retk_mcp_cli_options_t *options, char *out,
                              size_t cap)
{
    if (options->executable != NULL) {
        if (strlen(options->executable) >= cap) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "the --exec path is too long");
            return -1;
        }
        memcpy(out, options->executable, strlen(options->executable) + 1u);
        return 0;
    }
    return retk_mcp_executable(out, cap) == RETK_OK ? 0 : -1;
}

static int print_json(const retk_mcp_cli_result_t *results, size_t count,
                      const char *scope, const char *exe)
{
    char *buffer = (char *)malloc(RETK_MCP_CLI_JSON);
    retk_json_writer_t writer;
    size_t i;
    int ok = 1;

    if (buffer == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "mcp: json buffer allocation failed");
        return -1;
    }
    retk_json_init(&writer, buffer, RETK_MCP_CLI_JSON);
    ok = ok && retk_json_begin_object(&writer) == 0;
    ok = ok && retk_json_key(&writer, "scope") == 0 &&
         retk_json_string(&writer, scope) == 0;
    ok = ok && retk_json_key(&writer, "executable") == 0 &&
         retk_json_string(&writer, exe) == 0;
    ok = ok && retk_json_key(&writer, "clients") == 0 &&
         retk_json_begin_array(&writer) == 0;
    for (i = 0u; i < count && ok; ++i) {
        const retk_mcp_cli_result_t *result = &results[i];

        ok = ok && retk_json_begin_object(&writer) == 0;
        ok = ok && retk_json_key(&writer, "id") == 0 &&
             retk_json_string(&writer, result->client->id) == 0;
        ok = ok && retk_json_key(&writer, "label") == 0 &&
             retk_json_string(&writer, result->client->label) == 0;
        ok = ok && retk_json_key(&writer, "path") == 0 &&
             retk_json_string(&writer, result->path) == 0;
        ok = ok && retk_json_key(&writer, "detected") == 0 &&
             retk_json_bool(&writer, result->detected) == 0;
        ok = ok && retk_json_key(&writer, "installed") == 0 &&
             retk_json_bool(&writer, result->installed) == 0;
        ok = ok && retk_json_key(&writer, "changed") == 0 &&
             retk_json_bool(&writer, result->changed) == 0;
        ok = ok && retk_json_key(&writer, "failed") == 0 &&
             retk_json_bool(&writer, result->failed) == 0;
        ok = ok && retk_json_key(&writer, "report") == 0 &&
             retk_json_string(&writer, result->report) == 0;
        ok = ok && retk_json_end_object(&writer) == 0;
    }
    ok = ok && retk_json_end_array(&writer) == 0;
    ok = ok && retk_json_end_object(&writer) == 0;
    ok = ok && retk_json_finish(&writer) == 0;
    if (!ok) {
        free(buffer);
        retk_error_set(RETK_E_INTERNAL, "mcp: json output overflow");
        return -1;
    }
    (void)printf("%s\n", buffer);
    free(buffer);
    return 0;
}

static int cmd_serve(retk_cli_t *cli, int argc, char **argv)
{
    retk_status_t status;

    (void)argv;
    if (argc != 0) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "mcp serve takes no arguments");
        return retk_cli_fail("mcp serve");
    }
    status = retk_mcp_serve(cli->ctx);
    if (status != RETK_OK) {
        return retk_cli_fail("mcp serve");
    }
    return RETK_EXIT_OK;
}

static int cmd_install(retk_cli_t *cli, int argc, char **argv)
{
    retk_mcp_cli_options_t options;
    retk_mcp_cli_result_t results[RETK_MCP_CLI_RESULTS];
    char executable[RETK_MCP_CLI_PATH];
    size_t count = 0u;
    size_t failures = 0u;
    size_t index;
    int printed;

    (void)cli;
    if (parse_options(argc, argv, &options) != 0) {
        return retk_cli_fail("mcp install");
    }
    if (resolve_executable(&options, executable, sizeof(executable)) != 0) {
        return retk_cli_fail("mcp install");
    }
    memset(results, 0, sizeof(results));

    for (index = 0u; index < retk_mcp_client_count(); ++index) {
        const retk_mcp_client_t *client = retk_mcp_client_at(index);
        retk_mcp_cli_result_t *result;
        int detected;
        retk_status_t status;

        if (options.client_id != NULL &&
            strcmp(client->id, options.client_id) != 0) {
            continue;
        }
        detected = retk_mcp_client_detected(client);
        if (options.client_id == NULL && options.all == 0 && detected == 0) {
            continue;
        }
        if (count >= RETK_MCP_CLI_RESULTS) {
            break;
        }
        result = &results[count++];
        result->client = client;
        result->detected = detected;
        if (retk_mcp_client_config_path(client, options.scope_global,
                                        result->path,
                                        sizeof(result->path)) != RETK_OK) {
            (void)snprintf(result->report, sizeof(result->report),
                           "skipped %s: no project-scope config, use --global",
                           client->label);
            (void)fprintf(stderr, "retk: mcp install: %s\n", result->report);
            continue;
        }
        status = retk_mcp_install_client(client, executable,
                                         options.scope_global,
                                         options.dry_run, result->report,
                                         sizeof(result->report),
                                         &result->changed);
        if (status != RETK_OK) {
            const retk_error_t *error = retk_last_error();

            result->failed = 1;
            if (error->message[0] != '\0') {
                (void)snprintf(result->report, sizeof(result->report),
                               "failed %s: %s", client->label,
                               error->message);
            } else {
                (void)snprintf(result->report, sizeof(result->report),
                               "failed %s: %s", client->label,
                               retk_status_string(status));
            }
            failures++;
        }
        result->installed =
            retk_mcp_client_installed(client, options.scope_global);
    }

    if (options.json != 0) {
        printed = print_json(results, count,
                             options.scope_global != 0 ? "global" : "project",
                             executable);
        if (printed != 0) {
            return retk_cli_fail("mcp install");
        }
    } else {
        for (index = 0u; index < count; ++index) {
            (void)printf("%s\n", results[index].report);
        }
        (void)printf("executable: %s\n", executable);
        if (count == 0u) {
            (void)printf(
                "no supported AI client detected; use --client <id> or "
                "--all\n");
            (void)printf(
                "known clients:");
            for (index = 0u; index < retk_mcp_client_count(); ++index) {
                (void)printf(" %s", retk_mcp_client_at(index)->id);
            }
            (void)printf("\n");
        }
    }
    return failures == 0u ? RETK_EXIT_OK : RETK_EXIT_FAILURE;
}

static int cmd_status(int argc, char **argv)
{
    retk_mcp_cli_options_t options;
    retk_mcp_cli_result_t results[RETK_MCP_CLI_RESULTS];
    size_t count = 0u;
    size_t index;

    if (parse_options(argc, argv, &options) != 0) {
        return retk_cli_fail("mcp status");
    }
    if (options.dry_run != 0 || options.executable != NULL ||
        options.all != 0) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "mcp status accepts --client, --local and --json");
        return retk_cli_fail("mcp status");
    }
    memset(results, 0, sizeof(results));
    for (index = 0u; index < retk_mcp_client_count(); ++index) {
        const retk_mcp_client_t *client = retk_mcp_client_at(index);
        retk_mcp_cli_result_t *result;

        if (options.client_id != NULL &&
            strcmp(client->id, options.client_id) != 0) {
            continue;
        }
        if (count >= RETK_MCP_CLI_RESULTS) {
            break;
        }
        result = &results[count++];
        result->client = client;
        result->detected = retk_mcp_client_detected(client);
        if (retk_mcp_client_config_path(client, options.scope_global,
                                        result->path,
                                        sizeof(result->path)) != RETK_OK) {
            result->path[0] = '\0';
        }
        result->installed =
            retk_mcp_client_installed(client, options.scope_global);
    }
    if (options.json != 0) {
        if (print_json(results, count,
                       options.scope_global != 0 ? "global" : "project",
                       "") != 0) {
            return retk_cli_fail("mcp status");
        }
        return RETK_EXIT_OK;
    }
    (void)printf("%-10s %-9s %-10s %s\n", "client", "detected", "installed",
                 "config");
    for (index = 0u; index < count; ++index) {
        const retk_mcp_cli_result_t *result = &results[index];

        (void)printf("%-10s %-9s %-10s %s\n", result->client->id,
                     result->detected != 0 ? "yes" : "no",
                     result->installed != 0 ? "yes" : "no",
                     result->path[0] != '\0' ? result->path
                                             : "<no project config>");
    }
    return RETK_EXIT_OK;
}

int retk_cmd_mcp(retk_cli_t *cli, int argc, char **argv)
{
    const char *subcommand;

    if (cli == NULL || argc < 1 || argv == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "mcp expects one of: serve, install, status");
        return retk_cli_fail("mcp");
    }
    subcommand = argv[0];
    if (strcmp(subcommand, "serve") == 0) {
        return cmd_serve(cli, argc - 1, &argv[1]);
    }
    if (strcmp(subcommand, "install") == 0) {
        return cmd_install(cli, argc - 1, &argv[1]);
    }
    if (strcmp(subcommand, "status") == 0) {
        return cmd_status(argc - 1, &argv[1]);
    }
    retk_error_set(RETK_E_INVALID_ARGUMENT, "unknown mcp subcommand '%s'",
                   subcommand);
    return retk_cli_fail("mcp");
}
