/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "agent/internal/agent_internal.h"
#include "arch/internal/arch_internal.h"
#include "core/capabilities.h"
#include "core/internal.h"
#include "core/json_writer.h"
#include "disasm/internal/disasm_internal.h"
#include "mcp/mcp.h"

#define RETK_MCP_LIST_DEFAULT 256u
#define RETK_MCP_LIST_MAX 256u
#define RETK_MCP_DISASM_DEFAULT 32u
#define RETK_MCP_DISASM_MAX 1024u
#define RETK_MCP_ANALYZE_DEFAULT 128u
#define RETK_MCP_TEXT_MAX 1024u

/* --------------------------------------------------------------- helpers */

static int put_hex_value(retk_json_writer_t *writer, uint64_t value)
{
    char text[24];
    int length = snprintf(text, sizeof(text), "0x%llx",
                          (unsigned long long)value);

    if (length <= 0) {
        return -1;
    }
    return retk_json_string(writer, text);
}

static int put_hex_member(retk_json_writer_t *writer, const char *key,
                          uint64_t value)
{
    if (retk_json_key(writer, key) != 0) {
        return -1;
    }
    return put_hex_value(writer, value);
}

static int put_string_or_null(retk_json_writer_t *writer, const char *key,
                              const char *value)
{
    if (retk_json_key(writer, key) != 0) {
        return -1;
    }
    if (value == NULL) {
        return retk_json_raw(writer, "null");
    }
    return retk_json_string(writer, value);
}

static const char *format_name(retk_format_t format)
{
    switch (format) {
    case RETK_FORMAT_ELF:
        return "elf";
    case RETK_FORMAT_PE:
        return "pe";
    default:
        return "unknown";
    }
}

static const char *arch_name(retk_arch_t arch)
{
    switch (arch) {
    case RETK_ARCH_X86:
        return "x86";
    case RETK_ARCH_X86_64:
        return "x86_64";
    case RETK_ARCH_ARM64:
        return "arm64";
    case RETK_ARCH_ARM:
        return "arm";
    case RETK_ARCH_THUMB:
        return "thumb";
    default:
        return "unknown";
    }
}

static const char *symbol_kind_name(retk_symbol_kind_t kind)
{
    switch (kind) {
    case RETK_SYMBOL_FUNCTION:
        return "function";
    case RETK_SYMBOL_OBJECT:
        return "object";
    case RETK_SYMBOL_NOTYPE:
        return "notype";
    default:
        return "unknown";
    }
}

static const char *opcode_name(retk_opcode_t opcode)
{
    switch (opcode) {
    case RETK_OP_MOV:
        return "mov";
    case RETK_OP_ADD:
        return "add";
    case RETK_OP_SUB:
        return "sub";
    case RETK_OP_MUL:
        return "mul";
    case RETK_OP_DIV:
        return "div";
    case RETK_OP_AND:
        return "and";
    case RETK_OP_OR:
        return "or";
    case RETK_OP_XOR:
        return "xor";
    case RETK_OP_SHL:
        return "shl";
    case RETK_OP_SHR:
        return "shr";
    case RETK_OP_CMP:
        return "cmp";
    case RETK_OP_TEST:
        return "test";
    case RETK_OP_LEA:
        return "lea";
    case RETK_OP_PUSH:
        return "push";
    case RETK_OP_POP:
        return "pop";
    case RETK_OP_JMP:
        return "jmp";
    case RETK_OP_JCC:
        return "jcc";
    case RETK_OP_CALL:
        return "call";
    case RETK_OP_RET:
        return "ret";
    case RETK_OP_NOP:
        return "nop";
    case RETK_OP_OTHER:
        return "other";
    default:
        return "invalid";
    }
}

static const char *operand_kind_name(retk_operand_kind_t kind)
{
    switch (kind) {
    case RETK_OPERAND_REG:
        return "reg";
    case RETK_OPERAND_IMM:
        return "imm";
    case RETK_OPERAND_MEM:
        return "mem";
    default:
        return "none";
    }
}

static retk_status_t arg_path(const retk_json_value_t *arguments,
                              const char **out)
{
    const char *path = retk_json_member_string(arguments, "path");

    if (path == NULL || path[0] == '\0') {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "tool argument 'path' is required");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = path;
    return RETK_OK;
}

static size_t arg_size(const retk_json_value_t *arguments, const char *key,
                       size_t fallback, size_t maximum)
{
    int64_t value;

    if (retk_json_member_int(arguments, key, &value) != 0 || value <= 0) {
        return fallback;
    }
    if ((uint64_t)value > maximum) {
        return maximum;
    }
    return (size_t)value;
}

static retk_status_t arg_bool(const retk_json_value_t *arguments,
                              const char *key, int fallback, int *out)
{
    const retk_json_value_t *value = retk_json_get_member(arguments, key);

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (value == NULL) {
        *out = fallback;
        return RETK_OK;
    }
    if (retk_json_value_bool(value, out) != 0) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "tool argument '%s' must be a boolean", key);
        return RETK_E_INVALID_ARGUMENT;
    }
    return RETK_OK;
}

static int arg_u64(const retk_json_value_t *arguments, const char *key,
                   uint64_t *out)
{
    const retk_json_value_t *value = retk_json_get_member(arguments, key);
    int64_t number;

    if (value == NULL) {
        return 0;
    }
    if (retk_json_value_type(value) == RETK_JSON_NUMBER) {
        if (retk_json_value_int(value, &number) != 0 || number < 0) {
            return -1;
        }
        *out = (uint64_t)number;
        return 1;
    }
    if (retk_json_value_type(value) == RETK_JSON_STRING) {
        const char *text = retk_json_value_string(value);
        char *end = NULL;
        unsigned long long parsed;

        if (text == NULL || text[0] == '\0' || text[0] == '-') {
            return -1;
        }
        errno = 0;
        parsed = strtoull(text, &end, 0);
        if (errno == ERANGE || end == text || *end != '\0') {
            return -1;
        }
        *out = (uint64_t)parsed;
        return 1;
    }
    return -1;
}

static int text_matches(const char *text, const char *filter)
{
    if (filter == NULL) {
        return 1;
    }
    if (text == NULL) {
        return 0;
    }
    return strstr(text, filter) != NULL;
}

/* ------------------------------------------------------------------ info */

static retk_status_t tool_capabilities(retk_context_t *ctx,
                                       const retk_json_value_t *arguments,
                                       char *out, size_t cap, size_t *used)
{
    (void)ctx;
    (void)arguments;
    return retk_capabilities_json(out, cap, used);
}

static retk_status_t tool_info(retk_context_t *ctx,
                               const retk_json_value_t *arguments, char *out,
                               size_t cap, size_t *used)
{
    const char *path = NULL;
    retk_binary_t *binary = NULL;
    retk_json_writer_t writer;
    retk_status_t status = arg_path(arguments, &path);
    retk_format_t format = RETK_FORMAT_UNKNOWN;
    retk_arch_t arch = RETK_ARCH_UNKNOWN;
    uint64_t entry = 0u;
    char sha[RETK_SHA256_HEX_SIZE];
    int include_hash = 0;
    int include_strings = 0;
    int has_entry;
    int ok = 1;

    if (status != RETK_OK) {
        return status;
    }
    status = arg_bool(arguments, "include_hash", 0, &include_hash);
    if (status == RETK_OK) {
        status = arg_bool(arguments, "include_strings", 0, &include_strings);
    }
    if (status != RETK_OK) {
        return status;
    }
    status = retk_binary_open(ctx, path, &binary);
    if (status != RETK_OK) {
        return status;
    }
    sha[0] = '\0';
    has_entry = retk_binary_entry(binary, &entry) == RETK_OK;
    (void)retk_binary_format(binary, &format);
    (void)retk_binary_arch(binary, &arch);
    if (include_hash) {
        status = retk_binary_sha256(binary, sha, sizeof(sha));
        if (status != RETK_OK) {
            retk_binary_close(binary);
            return status;
        }
    }
    if (include_strings) {
        status = retk_binary_prepare_strings(binary);
        if (status != RETK_OK) {
            retk_binary_close(binary);
            return status;
        }
    }

    retk_json_init(&writer, out, cap);
    ok = ok && retk_json_begin_object(&writer) == 0;
    ok = ok && retk_json_key(&writer, "path") == 0 &&
         retk_json_string(&writer, path) == 0;
    ok = ok && retk_json_key(&writer, "format") == 0 &&
         retk_json_string(&writer, format_name(format)) == 0;
    ok = ok && retk_json_key(&writer, "arch") == 0 &&
         retk_json_string(&writer, arch_name(arch)) == 0;
    if (has_entry) {
        ok = ok && put_hex_member(&writer, "entry", entry) == 0;
    } else {
        ok = ok && retk_json_key(&writer, "entry") == 0 &&
             retk_json_raw(&writer, "null") == 0;
    }
    ok = ok && retk_json_key(&writer, "sha256") == 0;
    ok = ok && (include_hash ? retk_json_string(&writer, sha) == 0
                             : retk_json_raw(&writer, "null") == 0);
    ok = ok && retk_json_key(&writer, "sections") == 0 &&
         retk_json_uint64(&writer, retk_binary_section_count(binary)) == 0;
    ok = ok && retk_json_key(&writer, "symbols") == 0 &&
         retk_json_uint64(&writer, retk_binary_symbol_count(binary)) == 0;
    ok = ok && retk_json_key(&writer, "imports") == 0 &&
         retk_json_uint64(&writer, retk_binary_import_count(binary)) == 0;
    ok = ok && retk_json_key(&writer, "strings") == 0;
    ok = ok && (include_strings
                    ? retk_json_uint64(&writer,
                                       retk_binary_string_count(binary)) == 0
                    : retk_json_raw(&writer, "null") == 0);
    ok = ok && retk_json_end_object(&writer) == 0;
    ok = ok && retk_json_finish(&writer) == 0;

    retk_binary_close(binary);
    if (!ok) {
        retk_error_set(RETK_E_INTERNAL, "info payload overflow");
        return RETK_E_INTERNAL;
    }
    if (used != NULL) {
        *used = writer.len;
    }
    return RETK_OK;
}

/* ------------------------------------------------------------- listings */

typedef enum {
    RETK_LIST_SECTIONS = 0,
    RETK_LIST_SYMBOLS,
    RETK_LIST_IMPORTS,
    RETK_LIST_STRINGS
} retk_list_kind_t;

typedef struct {
    const char *name;
    uint64_t    va;
    uint64_t    offset;
    uint64_t    size;
    uint32_t    type;
    uint64_t    flags;
    retk_symbol_kind_t symbol_kind;
    uint16_t    section_index;
    uint8_t     binding;
    const char *module;
    uint16_t    ordinal;
    uint8_t     by_ordinal;
    char        text[RETK_MCP_TEXT_MAX + 1u];
} retk_list_item_t;

static int emit_item(retk_json_writer_t *writer, const retk_binary_t *binary,
                     retk_list_kind_t kind, size_t index)
{
    retk_list_item_t item;
    int ok = 1;

    memset(&item, 0, sizeof(item));
    if (kind == RETK_LIST_SECTIONS) {
        retk_section_t section;

        if (retk_binary_section_at(binary, index, &section) != RETK_OK) {
            return -1;
        }
        item.name = section.name;
        item.va = section.va;
        item.offset = section.offset;
        item.size = section.size;
        item.type = section.type;
        item.flags = section.flags;
        ok = ok && retk_json_begin_object(writer) == 0;
        ok = ok && put_string_or_null(writer, "name", item.name) == 0;
        ok = ok && put_hex_member(writer, "va", item.va) == 0;
        ok = ok && put_hex_member(writer, "offset", item.offset) == 0;
        ok = ok && retk_json_key(writer, "size") == 0 &&
             retk_json_uint64(writer, item.size) == 0;
        ok = ok && retk_json_key(writer, "type") == 0 &&
             retk_json_uint64(writer, item.type) == 0;
        ok = ok && put_hex_member(writer, "flags", item.flags) == 0;
        ok = ok && retk_json_end_object(writer) == 0;
        return ok ? 0 : -1;
    }
    if (kind == RETK_LIST_SYMBOLS) {
        retk_symbol_t symbol;

        if (retk_binary_symbol_at(binary, index, &symbol) != RETK_OK) {
            return -1;
        }
        ok = ok && retk_json_begin_object(writer) == 0;
        ok = ok && put_string_or_null(writer, "name", symbol.name) == 0;
        ok = ok && put_hex_member(writer, "va", symbol.va) == 0;
        ok = ok && retk_json_key(writer, "size") == 0 &&
             retk_json_uint64(writer, symbol.size) == 0;
        ok = ok && retk_json_key(writer, "kind") == 0 &&
             retk_json_string(writer, symbol_kind_name(symbol.kind)) == 0;
        ok = ok && retk_json_key(writer, "binding") == 0 &&
             retk_json_uint64(writer, symbol.binding) == 0;
        ok = ok && retk_json_key(writer, "section") == 0 &&
             retk_json_uint64(writer, symbol.section_index) == 0;
        ok = ok && retk_json_end_object(writer) == 0;
        return ok ? 0 : -1;
    }
    if (kind == RETK_LIST_IMPORTS) {
        retk_import_t import_entry;

        if (retk_binary_import_at(binary, index, &import_entry) != RETK_OK) {
            return -1;
        }
        ok = ok && retk_json_begin_object(writer) == 0;
        ok = ok && put_string_or_null(writer, "module", import_entry.module) == 0;
        ok = ok && put_string_or_null(writer, "name", import_entry.name) == 0;
        ok = ok && put_hex_member(writer, "iat_va", import_entry.iat_va) == 0;
        ok = ok && retk_json_key(writer, "ordinal") == 0 &&
             retk_json_uint64(writer, import_entry.ordinal) == 0;
        ok = ok && retk_json_key(writer, "by_ordinal") == 0 &&
             retk_json_bool(writer, import_entry.by_ordinal != 0) == 0;
        ok = ok && retk_json_end_object(writer) == 0;
        return ok ? 0 : -1;
    }
    {
        retk_string_t string;
        size_t length;

        if (retk_binary_string_at(binary, index, &string) != RETK_OK) {
            return -1;
        }
        length = string.length;
        if (length > RETK_MCP_TEXT_MAX) {
            length = RETK_MCP_TEXT_MAX;
        }
        memcpy(item.text, string.bytes, length);
        item.text[length] = '\0';
        ok = ok && retk_json_begin_object(writer) == 0;
        ok = ok && put_hex_member(writer, "va", string.va) == 0;
        ok = ok && retk_json_key(writer, "text") == 0 &&
             retk_json_string(writer, item.text) == 0;
        ok = ok && retk_json_key(writer, "length") == 0 &&
             retk_json_uint64(writer, string.length) == 0;
        ok = ok && retk_json_end_object(writer) == 0;
        return ok ? 0 : -1;
    }
}

static retk_status_t tool_list(retk_context_t *ctx,
                               const retk_json_value_t *arguments, char *out,
                               size_t cap, size_t *used,
                               retk_list_kind_t kind)
{
    const char *path = NULL;
    const char *filter = retk_json_member_string(arguments, "filter");
    size_t limit = arg_size(arguments, "limit", RETK_MCP_LIST_DEFAULT,
                            RETK_MCP_LIST_MAX);
    size_t page_offset = arg_size(arguments, "offset", 0u, SIZE_MAX);
    retk_binary_t *binary = NULL;
    retk_json_writer_t writer;
    retk_status_t status = arg_path(arguments, &path);
    size_t total = 0u;
    size_t emitted = 0u;
    size_t index;
    size_t count;
    int ok = 1;

    if (status != RETK_OK) {
        return status;
    }
    status = retk_binary_open(ctx, path, &binary);
    if (status != RETK_OK) {
        return status;
    }
    if (kind == RETK_LIST_STRINGS) {
        status = retk_binary_prepare_strings(binary);
        if (status != RETK_OK) {
            retk_binary_close(binary);
            return status;
        }
    }
    switch (kind) {
    case RETK_LIST_SECTIONS:
        count = retk_binary_section_count(binary);
        break;
    case RETK_LIST_SYMBOLS:
        count = retk_binary_symbol_count(binary);
        break;
    case RETK_LIST_IMPORTS:
        count = retk_binary_import_count(binary);
        break;
    default:
        count = retk_binary_string_count(binary);
        break;
    }

    retk_json_init(&writer, out, cap);
    ok = ok && retk_json_begin_object(&writer) == 0;
    ok = ok && retk_json_key(&writer, "path") == 0 &&
         retk_json_string(&writer, path) == 0;
    ok = ok && retk_json_key(&writer, "offset") == 0 &&
         retk_json_uint64(&writer, page_offset) == 0;
    ok = ok && retk_json_key(&writer, "items") == 0 &&
         retk_json_begin_array(&writer) == 0;
    for (index = 0u; index < count; ++index) {
        retk_list_item_t probe;
        int matched = 1;

        if (filter != NULL) {
            if (kind == RETK_LIST_SECTIONS) {
                retk_section_t section;

                if (retk_binary_section_at(binary, index, &section) !=
                    RETK_OK) {
                    continue;
                }
                matched = text_matches(section.name, filter);
            } else if (kind == RETK_LIST_SYMBOLS) {
                retk_symbol_t symbol;

                if (retk_binary_symbol_at(binary, index, &symbol) !=
                    RETK_OK) {
                    continue;
                }
                matched = text_matches(symbol.name, filter);
            } else if (kind == RETK_LIST_IMPORTS) {
                retk_import_t import_entry;

                if (retk_binary_import_at(binary, index, &import_entry) !=
                    RETK_OK) {
                    continue;
                }
                matched = text_matches(import_entry.name, filter) ||
                          text_matches(import_entry.module, filter);
            } else {
                retk_string_t string;

                status = retk_binary_string_at(binary, index, &string);
                if (status != RETK_OK) {
                    retk_binary_close(binary);
                    return status;
                }
                memset(&probe, 0, sizeof(probe));
                {
                    size_t length = string.length;

                    if (length > RETK_MCP_TEXT_MAX) {
                        length = RETK_MCP_TEXT_MAX;
                    }
                    memcpy(probe.text, string.bytes, length);
                    probe.text[length] = '\0';
                }
                matched = text_matches(probe.text, filter);
            }
        }
        if (matched == 0) {
            continue;
        }
        if (total >= page_offset && emitted < limit) {
            if (emit_item(&writer, binary, kind, index) != 0) {
                ok = 0;
                break;
            }
            emitted++;
        }
        total++;
    }
    ok = ok && retk_json_end_array(&writer) == 0;
    ok = ok && retk_json_key(&writer, "total") == 0 &&
         retk_json_uint64(&writer, total) == 0;
    ok = ok && retk_json_key(&writer, "returned") == 0 &&
         retk_json_uint64(&writer, emitted) == 0;
    ok = ok && retk_json_key(&writer, "truncated") == 0 &&
         retk_json_bool(&writer, page_offset < total &&
                                    emitted < total - page_offset) == 0;
    ok = ok && retk_json_key(&writer, "next_offset") == 0 &&
         retk_json_uint64(&writer,
                          page_offset > SIZE_MAX - emitted
                              ? SIZE_MAX
                              : page_offset + emitted) == 0;
    ok = ok && retk_json_end_object(&writer) == 0;
    ok = ok && retk_json_finish(&writer) == 0;

    retk_binary_close(binary);
    if (!ok) {
        retk_error_set(RETK_E_INTERNAL, "listing payload overflow");
        return RETK_E_INTERNAL;
    }
    if (used != NULL) {
        *used = writer.len;
    }
    return RETK_OK;
}

static retk_status_t tool_sections(retk_context_t *ctx,
                                   const retk_json_value_t *arguments,
                                   char *out, size_t cap, size_t *used)
{
    return tool_list(ctx, arguments, out, cap, used, RETK_LIST_SECTIONS);
}

static retk_status_t tool_symbols(retk_context_t *ctx,
                                  const retk_json_value_t *arguments,
                                  char *out, size_t cap, size_t *used)
{
    return tool_list(ctx, arguments, out, cap, used, RETK_LIST_SYMBOLS);
}

static retk_status_t tool_imports(retk_context_t *ctx,
                                  const retk_json_value_t *arguments,
                                  char *out, size_t cap, size_t *used)
{
    return tool_list(ctx, arguments, out, cap, used, RETK_LIST_IMPORTS);
}

static retk_status_t tool_strings(retk_context_t *ctx,
                                  const retk_json_value_t *arguments,
                                  char *out, size_t cap, size_t *used)
{
    return tool_list(ctx, arguments, out, cap, used, RETK_LIST_STRINGS);
}

/* --------------------------------------------------------------- disasm */

static const char *register_name(const retk_arch_descriptor_t *arch,
                                 uint16_t id)
{
    const retk_register_t *reg = retk_arch_reg_by_id(arch, id);

    return reg != NULL ? reg->name : NULL;
}

static int emit_operand(retk_json_writer_t *writer,
                        const retk_operand_t *operand,
                        const retk_arch_descriptor_t *arch)
{
    int ok = 1;

    ok = ok && retk_json_begin_object(writer) == 0;
    ok = ok && retk_json_key(writer, "kind") == 0 &&
         retk_json_string(writer, operand_kind_name(operand->kind)) == 0;
    ok = ok && retk_json_key(writer, "size") == 0 &&
         retk_json_uint64(writer, operand->size) == 0;
    if (operand->kind == RETK_OPERAND_REG) {
        ok = ok && retk_json_key(writer, "reg") == 0 &&
             retk_json_uint64(writer, operand->reg_id) == 0;
        ok = ok && put_string_or_null(writer, "reg_name",
                                      register_name(arch, operand->reg_id)) == 0;
    } else if (operand->kind == RETK_OPERAND_IMM) {
        ok = ok && retk_json_key(writer, "value") == 0 &&
             retk_json_int64(writer, operand->imm) == 0;
    } else if (operand->kind == RETK_OPERAND_MEM) {
        ok = ok && retk_json_key(writer, "base") == 0 &&
             retk_json_uint64(writer, operand->base_reg) == 0;
        ok = ok && retk_json_key(writer, "index") == 0 &&
             retk_json_uint64(writer, operand->index_reg) == 0;
        ok = ok && put_string_or_null(writer, "base_name",
                                      register_name(arch, operand->base_reg)) == 0;
        ok = ok && put_string_or_null(writer, "index_name",
                                      register_name(arch, operand->index_reg)) == 0;
        ok = ok && retk_json_key(writer, "scale") == 0 &&
             retk_json_uint64(writer, operand->scale) == 0;
        ok = ok && retk_json_key(writer, "disp") == 0 &&
             retk_json_int64(writer, operand->disp) == 0;
    }
    ok = ok && retk_json_end_object(writer) == 0;
    return ok ? 0 : -1;
}

static retk_status_t tool_disasm(retk_context_t *ctx,
                                 const retk_json_value_t *arguments, char *out,
                                 size_t cap, size_t *used)
{
    const char *path = NULL;
    size_t count = arg_size(arguments, "count", RETK_MCP_DISASM_DEFAULT,
                            RETK_MCP_DISASM_MAX);
    retk_binary_t *binary = NULL;
    retk_insn_t *insns = NULL;
    retk_disasm_text_t *texts = NULL;
    retk_arch_t public_arch;
    retk_arch_id_t arch_id = RETK_ARCH_ID_X86;
    const retk_arch_descriptor_t *arch;
    size_t insn_count = 0u;
    uint64_t address = 0u;
    int has_address;
    retk_json_writer_t writer;
    retk_status_t status = arg_path(arguments, &path);
    size_t i;
    int ok = 1;

    if (status != RETK_OK) {
        return status;
    }
    has_address = arg_u64(arguments, "va", &address);
    if (has_address < 0) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "tool argument 'va' must be a non-negative integer");
        return RETK_E_INVALID_ARGUMENT;
    }
    status = retk_binary_open(ctx, path, &binary);
    if (status != RETK_OK) {
        return status;
    }
    if (has_address == 0) {
        status = retk_binary_default_code_address(binary, &address);
        if (status != RETK_OK) {
            retk_binary_close(binary);
            return status;
        }
    }
    status = retk_disasm_range(ctx, binary, address, count, &insns,
                               &insn_count);
    if (status != RETK_OK) {
        retk_binary_close(binary);
        return status;
    }
    if (retk_disasm_available()) {
        status = retk_disasm_format(ctx, binary, insns, insn_count, &texts);
        if (status != RETK_OK) {
            retk_disasm_free(insns, insn_count);
            retk_binary_close(binary);
            return status;
        }
    }
    status = retk_binary_arch(binary, &public_arch);
    if (status == RETK_OK) {
        status = retk_arch_id_from_public(public_arch, &arch_id);
    }
    arch = status == RETK_OK ? retk_arch_get(arch_id) : NULL;
    if (status != RETK_OK || arch == NULL) {
        retk_disasm_format_free(texts);
        retk_disasm_free(insns, insn_count);
        retk_binary_close(binary);
        return status != RETK_OK ? status : RETK_E_ARCH;
    }

    retk_json_init(&writer, out, cap);
    ok = ok && retk_json_begin_object(&writer) == 0;
    ok = ok && retk_json_key(&writer, "path") == 0 &&
         retk_json_string(&writer, path) == 0;
    ok = ok && put_hex_member(&writer, "va", address) == 0;
    ok = ok && retk_json_key(&writer, "count") == 0 &&
         retk_json_uint64(&writer, insn_count) == 0;
    ok = ok && retk_json_key(&writer, "instructions") == 0 &&
         retk_json_begin_array(&writer) == 0;
    for (i = 0u; i < insn_count && ok; ++i) {
        const retk_insn_t *insn = &insns[i];
        uint8_t op;

        ok = ok && retk_json_begin_object(&writer) == 0;
        ok = ok && put_hex_member(&writer, "address", insn->address) == 0;
        ok = ok && retk_json_key(&writer, "size") == 0 &&
             retk_json_uint64(&writer, insn->size) == 0;
        ok = ok && retk_json_key(&writer, "opcode") == 0 &&
             retk_json_string(&writer, opcode_name(insn->opcode)) == 0;
        ok = ok && retk_json_key(&writer, "mnemonic") == 0;
        ok = ok && (texts != NULL
                        ? retk_json_string(&writer, texts[i].mnemonic) == 0
                        : retk_json_raw(&writer, "null") == 0);
        ok = ok && retk_json_key(&writer, "operand_text") == 0;
        ok = ok && (texts != NULL
                        ? retk_json_string(&writer, texts[i].operand_text) == 0
                        : retk_json_raw(&writer, "null") == 0);
        ok = ok && retk_json_key(&writer, "operands_truncated") == 0 &&
             retk_json_bool(&writer,
                            (insn->flags & RETK_INSN_FLAG_OPERANDS_TRUNCATED) != 0u) == 0;
        ok = ok && retk_json_key(&writer, "operands") == 0 &&
             retk_json_begin_array(&writer) == 0;
        for (op = 0u; op < insn->operand_count && op < 4u && ok; ++op) {
            if (emit_operand(&writer, &insn->operands[op], arch) != 0) {
                ok = 0;
            }
        }
        ok = ok && retk_json_end_array(&writer) == 0;
        ok = ok && retk_json_end_object(&writer) == 0;
    }
    ok = ok && retk_json_end_array(&writer) == 0;
    ok = ok && retk_json_end_object(&writer) == 0;
    ok = ok && retk_json_finish(&writer) == 0;

    retk_disasm_free(insns, insn_count);
    retk_disasm_format_free(texts);
    retk_binary_close(binary);
    if (!ok) {
        retk_error_set(RETK_E_INTERNAL, "disassembly payload overflow");
        return RETK_E_INTERNAL;
    }
    if (used != NULL) {
        *used = writer.len;
    }
    return RETK_OK;
}

/* --------------------------------------------------------------- analyze */

static retk_status_t tool_analyze(retk_context_t *ctx,
                                  const retk_json_value_t *arguments,
                                  char *out, size_t cap, size_t *used)
{
    const char *path = NULL;
    retk_binary_t *binary = NULL;
    retk_status_t status = arg_path(arguments, &path);

    if (status != RETK_OK) {
        return status;
    }
    status = retk_binary_open(ctx, path, &binary);
    if (status != RETK_OK) {
        return status;
    }
    status = retk_lane_b_analyze_json(ctx, binary, 0u,
                                      RETK_MCP_ANALYZE_DEFAULT, out, cap,
                                      used);
    retk_binary_close(binary);
    return status;
}

/* ----------------------------------------------------------------- table */

#define RETK_SCHEMA_EMPTY                                                      \
    "{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false}"

#define RETK_SCHEMA_PATH                                                       \
    "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\","       \
    "\"description\":\"Path to the binary on disk\"}},\"required\":[\"path\"]," \
    "\"additionalProperties\":false}"

#define RETK_SCHEMA_INFO                                                       \
    "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\","       \
    "\"description\":\"Path to the binary on disk\"},\"include_hash\":{\"type\":" \
    "\"boolean\",\"default\":false},\"include_strings\":{\"type\":" \
    "\"boolean\",\"default\":false}},\"required\":[\"path\"]," \
    "\"additionalProperties\":false}"

#define RETK_SCHEMA_FILTER                                                     \
    "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\","       \
    "\"description\":\"Path to the binary on disk\"},\"limit\":{\"type\":"      \
    "\"integer\",\"minimum\":1,\"maximum\":256,\"description\":\"Maximum "    \
    "items to return (default 256)\"},\"offset\":{\"type\":\"integer\","      \
    "\"minimum\":0,\"description\":\"Number of matching items to skip\"}," \
    "\"filter\":{\"type\":\"string\","         \
    "\"description\":\"Case-sensitive substring filter\"}},\"required\":"      \
    "[\"path\"],\"additionalProperties\":false}"

#define RETK_SCHEMA_DISASM                                                     \
    "{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\","       \
    "\"description\":\"Path to the binary on disk\"},\"va\":{\"type\":"        \
    "\"integer\",\"description\":\"Virtual address to start at; defaults to "  \
    "the first executable address when entry is zero\"},\"count\":{\"type\":\"integer\",\"minimum\":1,"        \
    "\"maximum\":1024,\"description\":\"Instruction count (default 32)\"}},"   \
    "\"required\":[\"path\"],\"additionalProperties\":false}"

static const retk_mcp_tool_t retk_mcp_tools[] = {
    { "retk_capabilities", "Capabilities",
      "Report which RETK subsystems are active in this build.",
      RETK_SCHEMA_EMPTY, tool_capabilities },
    { "retk_info", "Binary info",
      "Summarize a binary: format, architecture, entry point and table sizes. "
      "Hashing and string extraction are optional.",
      RETK_SCHEMA_INFO, tool_info },
    { "retk_sections", "Sections",
      "List sections with virtual address, file offset, size and flags.",
      RETK_SCHEMA_FILTER, tool_sections },
    { "retk_symbols", "Symbols",
      "List named, defined symbols sorted by virtual address.",
      RETK_SCHEMA_FILTER, tool_symbols },
    { "retk_imports", "Imports",
      "List imported functions with module and IAT slot.",
      RETK_SCHEMA_FILTER, tool_imports },
    { "retk_strings", "Strings",
      "List printable ASCII strings with their virtual addresses.",
      RETK_SCHEMA_FILTER, tool_strings },
    { "retk_disasm", "Disassemble",
      "Decode instructions at a virtual address using the Capstone backend.",
      RETK_SCHEMA_DISASM, tool_disasm },
    { "retk_analyze", "Analyze",
      "Run the analysis agent and return functions, cross-references and "
      "findings as a JSON report.",
      RETK_SCHEMA_PATH, tool_analyze },
};

size_t retk_mcp_tool_count(void)
{
    return sizeof(retk_mcp_tools) / sizeof(retk_mcp_tools[0]);
}

const retk_mcp_tool_t *retk_mcp_tool_at(size_t index)
{
    if (index >= retk_mcp_tool_count()) {
        return NULL;
    }
    return &retk_mcp_tools[index];
}

const retk_mcp_tool_t *retk_mcp_tool_find(const char *name)
{
    size_t i;

    if (name == NULL) {
        return NULL;
    }
    for (i = 0u; i < retk_mcp_tool_count(); ++i) {
        if (strcmp(retk_mcp_tools[i].name, name) == 0) {
            return &retk_mcp_tools[i];
        }
    }
    return NULL;
}

retk_status_t retk_mcp_call_tool(retk_context_t *ctx, const char *name,
                                 const retk_json_value_t *arguments,
                                 char *out, size_t cap, size_t *used)
{
    const retk_mcp_tool_t *tool = retk_mcp_tool_find(name);

    if (tool == NULL) {
        retk_error_set(RETK_E_NOT_FOUND, "unknown tool '%s'",
                       name == NULL ? "" : name);
        return RETK_E_NOT_FOUND;
    }
    if (out == NULL || cap == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (used != NULL) {
        *used = 0u;
    }
    return tool->handler(ctx, arguments, out, cap, used);
}
