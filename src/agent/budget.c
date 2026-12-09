#include "internal/agent_internal.h"

#include <string.h>

retk_status_t retk_budget_init(retk_budget_t *budget, uint64_t now_ms,
                               const retk_budget_limits_t *limits)
{
    if (budget == NULL || limits == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(budget, 0, sizeof(*budget));
    budget->deadline_ms = now_ms + limits->timeout_ms;
    budget->max_steps = limits->max_steps;
    budget->max_depth = limits->max_depth;
    budget->max_emulations = limits->max_emulations;
    budget->max_memory_bytes = limits->max_memory_bytes;
    return RETK_OK;
}

int retk_budget_allow(const retk_budget_t *budget, uint64_t now_ms)
{
    if (budget == NULL) {
        return 0;
    }
    if (now_ms >= budget->deadline_ms || budget->steps >= budget->max_steps) {
        return 0;
    }
    if (budget->max_depth > 0u && budget->depth >= budget->max_depth) {
        return 0;
    }
    if (budget->max_emulations > 0u &&
        budget->emulations >= budget->max_emulations) {
        return 0;
    }
    if (budget->max_memory_bytes > 0u &&
        budget->memory_used >= budget->max_memory_bytes) {
        return 0;
    }
    return 1;
}

void retk_budget_charge(retk_budget_t *budget, uint32_t steps,
                        uint32_t emulations, uint64_t memory_bytes)
{
    if (budget == NULL) {
        return;
    }
    budget->steps += steps;
    budget->emulations += emulations;
    budget->memory_used += memory_bytes;
}
