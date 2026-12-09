/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>

#include "core/capabilities.h"
#include "core/internal.h"
#include "core/json_writer.h"
#include "debug/internal/debug_internal.h"
#include "retk/assemble.h"
#include "retk/emulator.h"

retk_status_t retk_capabilities_json(char *buf, size_t cap, size_t *used)
{
    retk_json_writer_t writer;
    int ok = 1;

    if (buf == NULL || cap == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    retk_json_init(&writer, buf, cap);

    ok = ok && retk_json_begin_object(&writer) == 0;
    ok = ok && retk_json_key(&writer, "version") == 0 &&
         retk_json_string(&writer, retk_version_string()) == 0;
    ok = ok && retk_json_key(&writer, "abi") == 0 &&
         retk_json_string(&writer, RETK_ABI_VERSION) == 0;

    ok = ok && retk_json_key(&writer, "architectures") == 0 &&
         retk_json_begin_array(&writer) == 0;
    ok = ok && retk_json_string(&writer, "x86") == 0;
    ok = ok && retk_json_string(&writer, "x86_64") == 0;
    ok = ok && retk_json_string(&writer, "arm64") == 0;
    ok = ok && retk_json_string(&writer, "arm") == 0;
    ok = ok && retk_json_string(&writer, "thumb") == 0;
    ok = ok && retk_json_end_array(&writer) == 0;

    ok = ok && retk_json_key(&writer, "formats") == 0 &&
         retk_json_begin_array(&writer) == 0;
    ok = ok && retk_json_string(&writer, "elf") == 0;
    ok = ok && retk_json_string(&writer, "pe") == 0;
    ok = ok && retk_json_end_array(&writer) == 0;

    ok = ok && retk_json_key(&writer, "features") == 0 &&
         retk_json_begin_object(&writer) == 0;
    ok = ok && retk_json_key(&writer, "loader") == 0 &&
         retk_json_bool(&writer, 1) == 0;
    ok = ok && retk_json_key(&writer, "disasm") == 0 &&
         retk_json_bool(&writer, retk_disasm_available()) == 0;
    ok = ok && retk_json_key(&writer, "debugger") == 0 &&
         retk_json_bool(&writer, retk_debugger_available()) == 0;
    ok = ok && retk_json_key(&writer, "emulator") == 0 &&
         retk_json_bool(&writer, retk_emulator_available()) == 0;
    ok = ok && retk_json_key(&writer, "assembler") == 0 &&
         retk_json_bool(&writer, retk_assembler_available()) == 0;
    ok = ok && retk_json_key(&writer, "decompiler") == 0 &&
         retk_json_bool(&writer, 0) == 0;
    ok = ok && retk_json_key(&writer, "agent") == 0 &&
         retk_json_bool(&writer, 1) == 0;
    ok = ok && retk_json_key(&writer, "mcp") == 0 &&
         retk_json_bool(&writer, 1) == 0;
    ok = ok && retk_json_end_object(&writer) == 0;

    ok = ok && retk_json_end_object(&writer) == 0;
    ok = ok && retk_json_finish(&writer) == 0;

    if (!ok) {
        retk_error_set(RETK_E_INTERNAL, "capability document overflow");
        return RETK_E_INTERNAL;
    }
    if (used != NULL) {
        *used = writer.len;
    }
    return RETK_OK;
}
