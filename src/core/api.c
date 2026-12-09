/* SPDX-License-Identifier: Apache-2.0 */
#include <stdatomic.h>
#include <stdlib.h>

#include "arch/internal/arch_internal.h"
#include "core/internal.h"
#include "disasm/internal/disasm_internal.h"

#define RETK_DISASM_MAX_COUNT (1024u * 1024u)

static _Atomic(const retk_disasm_backend_t *) retk_disasm_backend;

retk_status_t retk_internal_register_disasm(
    const retk_disasm_backend_t *backend)
{
    if (backend == NULL || backend->range == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    atomic_store_explicit(&retk_disasm_backend, backend, memory_order_release);
    return RETK_OK;
}

void retk_internal_unregister_disasm(const retk_disasm_backend_t *backend)
{
    const retk_disasm_backend_t *expected = backend;

    (void)atomic_compare_exchange_strong_explicit(
        &retk_disasm_backend, &expected, NULL, memory_order_acq_rel,
        memory_order_acquire);
}

int retk_disasm_available(void)
{
    return atomic_load_explicit(&retk_disasm_backend, memory_order_acquire) !=
           NULL;
}

retk_status_t retk_disasm_range(retk_context_t *ctx, retk_binary_t *binary,
                                uint64_t va, size_t count, retk_insn_t **out,
                                size_t *out_count)
{
    const retk_disasm_backend_t *backend;

    if (ctx == NULL || binary == NULL || out == NULL || out_count == NULL ||
        count == 0 || count > RETK_DISASM_MAX_COUNT) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "invalid disassembly request");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_count = 0;

    backend = atomic_load_explicit(&retk_disasm_backend, memory_order_acquire);
    if (backend == NULL) {
        retk_error_set(RETK_E_UNSUPPORTED,
                       "no disassembly backend is registered");
        return RETK_E_UNSUPPORTED;
    }

    (void)va;
    return backend->range(ctx, binary, va, count, out, out_count);
}

retk_status_t retk_disasm_bytes(retk_context_t *ctx, retk_arch_t public_arch,
                                const uint8_t *bytes, size_t byte_count,
                                uint64_t va, size_t max_count,
                                retk_insn_t **out, size_t *out_count)
{
    return retk_disasm_bytes_endian(
        ctx, public_arch, RETK_ENDIAN_LITTLE, bytes, byte_count, va,
        max_count, out, out_count);
}

retk_status_t retk_disasm_bytes_endian(
    retk_context_t *ctx, retk_arch_t public_arch, retk_endian_t endian,
    const uint8_t *bytes, size_t byte_count, uint64_t va, size_t max_count,
    retk_insn_t **out, size_t *out_count)
{
    retk_arch_id_t arch_id;
    const retk_arch_descriptor_t *arch;
    retk_arch_descriptor_t ordered_arch;
    retk_status_t status;

    if (out == NULL || out_count == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "disassembly outputs are required");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_count = 0;
    if (ctx == NULL || bytes == NULL || byte_count == 0u ||
        byte_count > (size_t)RETK_DISASM_MAX_BUFFER_BYTES || max_count == 0u ||
        max_count > (size_t)RETK_DISASM_MAX_BUFFER_INSNS ||
        byte_count - 1u > UINT64_MAX - va) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "invalid byte-buffer disassembly request");
        return RETK_E_INVALID_ARGUMENT;
    }
    if (endian != RETK_ENDIAN_LITTLE && endian != RETK_ENDIAN_BIG) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "byte-buffer endian must be little or big");
        return RETK_E_INVALID_ARGUMENT;
    }
    if (!retk_disasm_available()) {
        retk_error_set(RETK_E_UNSUPPORTED,
                       "no disassembly backend is registered");
        return RETK_E_UNSUPPORTED;
    }
    status = retk_arch_id_from_public(public_arch, &arch_id);
    if (status != RETK_OK) {
        retk_error_set(RETK_E_ARCH, "unsupported byte-buffer architecture");
        return RETK_E_ARCH;
    }
    arch = retk_arch_get(arch_id);
    if (arch == NULL) {
        retk_error_set(RETK_E_ARCH, "no descriptor for the requested architecture");
        return RETK_E_ARCH;
    }
    ordered_arch = *arch;
    ordered_arch.little_endian = endian == RETK_ENDIAN_LITTLE;
#ifdef RETK_HAVE_CAPSTONE
    return retk_disasm_buffer_limited(
        &ordered_arch, bytes, byte_count, va, max_count,
        RETK_DISASM_FLAG_SKIP_INVALID, out, out_count, NULL);
#else
    (void)ordered_arch;
    retk_error_set(RETK_E_UNSUPPORTED,
                   "byte-buffer disassembly requires Capstone");
    return RETK_E_UNSUPPORTED;
#endif
}

void retk_disasm_free(retk_insn_t *insns, size_t count)
{
    (void)count;
    free(insns);
}
