#include "internal/disasm_internal.h"

#include <stdlib.h>
#include <string.h>

/* retk_disasm_free belongs to the core (src/core/api.c); this TU only calls
   it on its failure path. */

retk_status_t retk_disasm_buffer_limited(
    const retk_arch_descriptor_t *arch, const uint8_t *code, size_t len,
    uint64_t base_va, size_t max_count, uint32_t flags, retk_insn_t **out,
    size_t *out_count, uint64_t *out_error_va)
{
    retk_decoder_t *decoder = NULL;
    retk_insn_t *insns = NULL;
    size_t capacity;
    size_t count = 0;
    size_t offset = 0;
    retk_status_t status;

    if (out == NULL || out_count == NULL || max_count == 0u ||
        max_count > (size_t)RETK_DISASM_MAX_INSNS) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_count = 0;
    if (out_error_va != NULL) {
        *out_error_va = 0;
    }
    if (arch == NULL) {
        return RETK_E_ARCH;
    }
    if (len == 0) {
        return RETK_OK;
    }
    if (code == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }

    status = retk_decoder_create(arch, &decoder);
    if (status != RETK_OK) {
        return status;
    }

    capacity = len < max_count ? len : max_count;
    if (capacity > SIZE_MAX / sizeof(*insns)) {
        status = RETK_E_OUT_OF_MEMORY;
        goto fail;
    }
    insns = (retk_insn_t *)malloc(capacity * sizeof(*insns));
    if (insns == NULL) {
        status = RETK_E_OUT_OF_MEMORY;
        goto fail;
    }

    while (count < max_count) {
        retk_insn_t decoded;

        if (offset >= len) {
            break;
        }
        if (count == capacity) {
            retk_insn_t *grown;
            size_t new_capacity;

            if (capacity >= max_count) {
                status = RETK_E_UNSUPPORTED;
                goto fail;
            }
            new_capacity = capacity * 2u;
            if (new_capacity > max_count) {
                new_capacity = max_count;
            }
            if (new_capacity > SIZE_MAX / sizeof(*insns)) {
                status = RETK_E_OUT_OF_MEMORY;
                goto fail;
            }
            grown = (retk_insn_t *)realloc(insns,
                                           new_capacity * sizeof(*insns));
            if (grown == NULL) {
                status = RETK_E_OUT_OF_MEMORY;
                goto fail;
            }
            insns = grown;
            capacity = new_capacity;
        }

        status = retk_decoder_decode_one(decoder, code + offset, len - offset,
                                         base_va + (uint64_t)offset, &decoded,
                                         out_error_va);
        if (status == RETK_E_FORMAT) {
            if ((flags & RETK_DISASM_FLAG_SKIP_INVALID) == 0u) {
                goto fail;
            }
            memset(&decoded, 0, sizeof(decoded));
            decoded.address = base_va + (uint64_t)offset;
            decoded.size = 1u;
            decoded.opcode = RETK_OP_OTHER;
            decoded.flags = RETK_INSN_FLAG_INVALID;
            decoded.raw[0] = code[offset];
            if (out_error_va != NULL) {
                *out_error_va = decoded.address;
            }
        } else if (status != RETK_OK) {
            goto fail;
        }

        if (decoded.size == 0u) {
            status = RETK_E_INTERNAL;
            goto fail;
        }
        insns[count++] = decoded;
        offset += decoded.size;
    }

    retk_decoder_destroy(decoder);
    *out = insns;
    *out_count = count;
    return RETK_OK;

fail:
    retk_disasm_free(insns, count);
    retk_decoder_destroy(decoder);
    *out = NULL;
    *out_count = 0;
    return status;
}

retk_status_t retk_disasm_buffer(const retk_arch_descriptor_t *arch,
                                 const uint8_t *code, size_t len,
                                 uint64_t base_va, uint32_t flags,
                                 retk_insn_t **out, size_t *out_count,
                                 uint64_t *out_error_va)
{
    return retk_disasm_buffer_limited(
        arch, code, len, base_va, (size_t)RETK_DISASM_MAX_INSNS, flags, out,
        out_count, out_error_va);
}
