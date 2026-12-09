#include "internal/agent_internal.h"

#include "core/internal.h"

/*
 * Single entry point for M2: decode a range through the registered Lane B
 * backend, run the budgeted agent over the resulting IR, and serialize the
 * findings. Fatia A calls this from cmd_analyze; no CLI or persistence file is
 * touched here, and no target bytes are ever executed.
 */
retk_status_t retk_lane_b_analyze_json(retk_context_t *ctx,
                                       retk_binary_t *binary, uint64_t va,
                                       size_t count, char *buf, size_t cap,
                                       size_t *used)
{
    retk_insn_t *insns = NULL;
    size_t insn_count = 0;
    retk_agent_engine_t *engine = NULL;
    retk_budget_limits_t limits = {
        5000u, 64u, 8u, 0u, 1u << 20
    };
    uint64_t now;
    retk_status_t st;

    if (used == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *used = 0;
    if (ctx == NULL || binary == NULL || buf == NULL || cap == 0u ||
        count == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (va == 0u) {
        st = retk_binary_entry(binary, &va);
        if (st != RETK_OK) {
            return st;
        }
    }

    st = retk_disasm_range(ctx, binary, va, count, &insns, &insn_count);
    if (st != RETK_OK) {
        return st;
    }

    now = retk_now_ms();
    st = retk_agent_create(insns, insn_count, &limits, now, &engine);
    if (st != RETK_OK) {
        retk_disasm_free(insns, insn_count);
        return st;
    }
    (void)retk_agent_run(engine, now); /* budget exhaustion yields partial IR */

    st = retk_agent_report(engine, buf, cap, used);
    retk_agent_destroy(engine);
    retk_disasm_free(insns, insn_count);
    return st;
}
