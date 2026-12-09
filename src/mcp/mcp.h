/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_MCP_H
#define RETK_MCP_H

#include <stddef.h>
#include <stdint.h>

#include "retk/retk.h"
#include "core/json_parse.h"

#define RETK_MCP_SERVER_NAME "retk"
#define RETK_MCP_SERVER_TITLE "RETK Reverse Engineering Toolkit"
#define RETK_MCP_PROTOCOL_LATEST "2025-06-18"
#define RETK_MCP_MESSAGE_MAX (4u * 1024u * 1024u)
#define RETK_MCP_RESPONSE_MAX (2u * 1024u * 1024u)
#define RETK_MCP_TOOL_BUF (1024u * 1024u)

/*
 * JSON shape each client expects around a stdio MCP server entry. The client
 * table in install.c maps every supported tool to one of these.
 */
typedef enum {
    RETK_MCP_SHAPE_OPENCODE = 0, /* mcp.servers.<name> {type:"local",command:[...]} */
    RETK_MCP_SHAPE_MCPSERVERS,   /* mcpServers.<name> {command,args} */
    RETK_MCP_SHAPE_CLAUDE,       /* mcpServers.<name> {type:"stdio",command,args} */
    RETK_MCP_SHAPE_VSCODE,       /* servers.<name> {type:"stdio",command,args} */
    RETK_MCP_SHAPE_ZED,          /* context_servers.<name> {source,command{...}} */
    RETK_MCP_SHAPE_CONTINUE      /* experimental.modelContextProtocolServers[] */
} retk_mcp_shape_t;

typedef struct {
    const char      *id;            /* stable CLI id, e.g. "opencode" */
    const char      *label;         /* human name */
    const char      *binary;        /* executable probed on PATH, or NULL */
    retk_mcp_shape_t shape;
    const char      *global_path;   /* supports ~ and %APPDATA% */
    const char      *global_path_windows; /* override on Windows, or NULL */
    const char      *project_path;  /* relative to cwd, or NULL */
} retk_mcp_client_t;

size_t retk_mcp_client_count(void);
const retk_mcp_client_t *retk_mcp_client_at(size_t index);
const retk_mcp_client_t *retk_mcp_client_find(const char *id);

/* Expands the client config path for the requested scope. */
retk_status_t retk_mcp_client_config_path(const retk_mcp_client_t *client,
                                          int global, char *out, size_t cap);
int retk_mcp_client_detected(const retk_mcp_client_t *client);
int retk_mcp_client_installed(const retk_mcp_client_t *client, int global);

/*
 * Merges the retk stdio server into the client's config. Existing keys are
 * preserved; an unparseable config is never overwritten. `*changed` is 1 when
 * the file content actually changed (or would change under dry_run).
 */
retk_status_t retk_mcp_install_client(const retk_mcp_client_t *client,
                                      const char *exe, int global,
                                      int dry_run, char *out, size_t cap,
                                      int *changed);

/* Absolute path of the running retk executable. */
retk_status_t retk_mcp_executable(char *out, size_t cap);

/* stdio JSON-RPC transport. Returns when stdin closes. */
retk_status_t retk_mcp_serve(retk_context_t *ctx);

/*
 * Handles one JSON-RPC message (single object or batch). On success *out is a
 * malloc'd response line without the trailing newline, or NULL when the input
 * carried only notifications. Caller frees with free().
 */
retk_status_t retk_mcp_handle_message(retk_context_t *ctx, const char *message,
                                      size_t len, char **out);

/* Tool dispatch shared by tools/call and tests. Payload is JSON text. */
retk_status_t retk_mcp_call_tool(retk_context_t *ctx, const char *name,
                                 const retk_json_value_t *arguments,
                                 char *out, size_t cap, size_t *used);

typedef retk_status_t (*retk_mcp_tool_fn)(retk_context_t *ctx,
                                          const retk_json_value_t *arguments,
                                          char *out, size_t cap,
                                          size_t *used);

typedef struct {
    const char  *name;
    const char  *title;
    const char  *description;
    const char  *input_schema; /* raw JSON, spliced verbatim */
    retk_mcp_tool_fn handler;
} retk_mcp_tool_t;

size_t retk_mcp_tool_count(void);
const retk_mcp_tool_t *retk_mcp_tool_at(size_t index);
const retk_mcp_tool_t *retk_mcp_tool_find(const char *name);

#endif /* RETK_MCP_H */
