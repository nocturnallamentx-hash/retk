/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include <retk/retk.h>

#include "arch/internal/arch_internal.h"
#include "core/internal.h"
#include "disasm/internal/disasm_internal.h"

/* One x86 instruction is at most 15 bytes; ARM64 is fixed at 4. The window
   bound keeps a single range request from reading an unbounded slice of the
   image while still letting `count` be the real limit for ordinary requests. */
#define RETK_RANGE_MAX_WINDOW (64u * 1024u)
#define RETK_X86_MAX_INSN_BYTES 15u

static retk_status_t lane_b_range(retk_context_t *ctx, retk_binary_t *binary,
                                  uint64_t va, size_t count,
                                  retk_insn_t **out, size_t *out_count)
{
    uint8_t *window;
    size_t want;
    size_t got = 0;
    retk_arch_t public_arch;
    retk_arch_id_t arch_id;
    const retk_arch_descriptor_t *arch;
    retk_insn_t *insns = NULL;
    size_t insn_count = 0;
    retk_status_t status;

    (void)ctx;

    if (out == NULL || out_count == NULL || binary == NULL || count == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_count = 0;

    status = retk_binary_arch(binary, &public_arch);
    if (status != RETK_OK) {
        return status;
    }
    status = retk_arch_id_from_public(public_arch, &arch_id);
    if (status != RETK_OK) {
        return status;
    }
    arch = retk_arch_get(arch_id);
    if (arch == NULL) {
        retk_error_set(RETK_E_ARCH, "no descriptor for the binary architecture");
        return RETK_E_ARCH;
    }

    want = count > RETK_RANGE_MAX_WINDOW / RETK_X86_MAX_INSN_BYTES
               ? RETK_RANGE_MAX_WINDOW
               : count * RETK_X86_MAX_INSN_BYTES;

    window = (uint8_t *)malloc(want);
    if (window == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "decode window allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }

    status = retk_binary_read(binary, va, window, want, &got);
    if (status != RETK_OK) {
        free(window);
        return status;
    }
    if (got == 0u) {
        free(window);
        retk_error_set_address(RETK_E_NOT_FOUND, va,
                               "no file-backed bytes at the requested range");
        return RETK_E_NOT_FOUND;
    }

    status = retk_disasm_buffer(arch, window, got, va,
                                RETK_DISASM_FLAG_SKIP_INVALID, &insns,
                                &insn_count, NULL);
    free(window);
    if (status != RETK_OK) {
        return status;
    }

    if (insn_count > count) {
        retk_insn_t *trimmed =
            (retk_insn_t *)malloc(count * sizeof(*trimmed));

        if (trimmed == NULL) {
            retk_disasm_free(insns, insn_count);
            retk_error_set(RETK_E_OUT_OF_MEMORY,
                           "trimmed decode allocation failed");
            return RETK_E_OUT_OF_MEMORY;
        }
        memcpy(trimmed, insns, count * sizeof(*trimmed));
        retk_disasm_free(insns, insn_count);
        insns = trimmed;
        insn_count = count;
    }

    *out = insns;
    *out_count = insn_count;
    return RETK_OK;
}

static const retk_disasm_backend_t lane_b_backend = { lane_b_range };

retk_status_t retk_lane_b_init(void)
{
    return retk_internal_register_disasm(&lane_b_backend);
}
