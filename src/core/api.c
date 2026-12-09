/* SPDX-License-Identifier: Apache-2.0 */
#include <stdatomic.h>
#include <stdlib.h>

#include "core/internal.h"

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

void retk_disasm_free(retk_insn_t *insns, size_t count)
{
    (void)count;
    free(insns);
}
