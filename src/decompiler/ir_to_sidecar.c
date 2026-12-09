#include "internal/decompiler_internal.h"

#include <string.h>

retk_status_t retk_ir_to_sidecar_bytes(const retk_insn_t *insns, size_t count,
                                       uint8_t *out, size_t cap, size_t *used)
{
    uint64_t expected;
    size_t total = 0;
    size_t i;

    if (used == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *used = 0;
    if (insns == NULL || out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (count == 0u) {
        return RETK_OK;
    }

    expected = insns[0].address;
    for (i = 0; i < count; ++i) {
        const retk_insn_t *insn = &insns[i];

        if (insn->size == 0u || insn->size > sizeof(insn->raw) ||
            insn->address != expected) {
            return RETK_E_STATE;
        }
        expected += insn->size;
        if (insn->size > cap - total) {
            return RETK_E_OUT_OF_MEMORY;
        }
        memcpy(out + total, insn->raw, insn->size);
        total += insn->size;
    }
    *used = total;
    return RETK_OK;
}

const char *retk_arch_name_for_sidecar(retk_arch_t arch)
{
    switch (arch) {
    case RETK_ARCH_X86:    return "x86";
    case RETK_ARCH_X86_64: return "x86_64";
    case RETK_ARCH_ARM64:  return "aarch64";
    case RETK_ARCH_ARM:    return "arm";
    case RETK_ARCH_THUMB:  return "thumb";
    case RETK_ARCH_UNKNOWN:
    default:               return NULL;
    }
}
