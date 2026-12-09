#include "internal/agent_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

retk_status_t retk_agent_create(const retk_insn_t *insns, size_t count,
                                const retk_budget_limits_t *limits,
                                uint64_t now_ms,
                                retk_agent_engine_t **out)
{
    retk_agent_engine_t *engine;
    retk_status_t st;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (limits == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    engine = (retk_agent_engine_t *)calloc(1, sizeof(*engine));
    if (engine == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    st = retk_analysis_create(insns, count, 0u, &engine->analysis);
    if (st != RETK_OK) {
        free(engine);
        return st;
    }
    st = retk_budget_init(&engine->budget, now_ms, limits);
    if (st != RETK_OK) {
        retk_analysis_destroy(engine->analysis);
        free(engine);
        return st;
    }
    engine->next_finding_id = 1u;
    engine->phase = RETK_PHASE_RECON;
    *out = engine;
    return RETK_OK;
}

void retk_agent_destroy(retk_agent_engine_t *engine)
{
    if (engine == NULL) {
        return;
    }
    retk_analysis_destroy(engine->analysis);
    free(engine->findings);
    free(engine);
}

static retk_status_t phase_recon(retk_agent_engine_t *engine)
{
    size_t i;
    retk_status_t st = retk_analysis_detect_functions(engine->analysis);

    if (st != RETK_OK) {
        return st;
    }
    for (i = 0; i < engine->analysis->function_count &&
                engine->finding_count < (size_t)RETK_AGENT_MAX_FINDINGS; ++i) {
        const retk_function_t *f = &engine->analysis->functions[i];
        const char *evidence = "symbol";
        char summary[RETK_AGENT_TEXT_MAX];

        if ((f->flags & RETK_FUNC_FLAG_ENTRY) != 0u) {
            evidence = "entry-point";
        } else if ((f->flags & RETK_FUNC_FLAG_CALL_TARGET) != 0u) {
            evidence = "call-target";
        } else if ((f->flags & RETK_FUNC_FLAG_PROLOGUE) != 0u) {
            evidence = "prologue";
        }
        (void)snprintf(summary, sizeof(summary), "function at 0x%llx",
                       (unsigned long long)f->start);
        st = retk_agent_add_finding(engine, RETK_FINDING_FUNCTION, f->start,
                                    0.6, summary, evidence, 0u);
        if (st != RETK_OK) {
            return st;
        }
    }
    return RETK_OK;
}

static retk_finding_id_t function_finding_at(const retk_agent_engine_t *engine,
                                             uint64_t address)
{
    size_t i;

    for (i = 0; i < engine->finding_count; ++i) {
        const retk_finding_t *f = &engine->findings[i];

        if (f->type == RETK_FINDING_FUNCTION && f->address == address) {
            return f->id;
        }
    }
    return 0u;
}

static retk_status_t phase_map(retk_agent_engine_t *engine)
{
    retk_analysis_t *a = engine->analysis;
    retk_status_t st;
    size_t i;

    st = retk_analysis_build_blocks(a);
    if (st != RETK_OK) {
        return st;
    }
    st = retk_analysis_build_cfg(a);
    if (st != RETK_OK) {
        return st;
    }
    st = retk_analysis_build_xrefs(a);
    if (st != RETK_OK) {
        return st;
    }
    st = retk_analysis_build_callgraph(a);
    if (st != RETK_OK) {
        return st;
    }
    for (i = 0; i < a->xref_count && engine->finding_count <
                                         (size_t)RETK_AGENT_MAX_FINDINGS; ++i) {
        const retk_xref_t *x = &a->xrefs[i];
        char summary[RETK_AGENT_TEXT_MAX];

        (void)snprintf(summary, sizeof(summary), "xref 0x%llx -> 0x%llx",
                       (unsigned long long)x->from,
                       (unsigned long long)x->to);
        st = retk_agent_add_finding(engine, RETK_FINDING_XREF, x->from,
                                    0.7, summary, "static-xref", 0u);
        if (st != RETK_OK) {
            return st;
        }
    }

    /* Enrich function findings with callees discovered by the call graph. */
    for (i = 0; i < a->call_count; ++i) {
        const retk_call_edge_t *call = &a->calls[i];
        const retk_function_t *caller = retk_store_function_at(a, call->site);
        retk_finding_id_t id;

        if (caller == NULL) {
            continue;
        }
        id = function_finding_at(engine, caller->start);
        if (id != 0u) {
            (void)retk_agent_add_related(engine, id, call->callee);
        }
    }
    return RETK_OK;
}

static retk_status_t phase_analyze(retk_agent_engine_t *engine)
{
    retk_analysis_t *a = engine->analysis;
    size_t i;
    retk_status_t st;

    for (i = 0; i < a->function_count &&
                engine->finding_count < (size_t)RETK_AGENT_MAX_FINDINGS; ++i) {
        const retk_function_t *f = &a->functions[i];

        if ((f->flags & RETK_FUNC_FLAG_IN_CYCLE) == 0u) {
            continue;
        }
        st = retk_agent_add_finding(engine, RETK_FINDING_CYCLE, f->start,
                                    0.5, "recursive call cycle", "callgraph",
                                    f->id);
        if (st != RETK_OK) {
            return st;
        }
    }
    for (i = 0; i < a->block_count &&
                engine->finding_count < (size_t)RETK_AGENT_MAX_FINDINGS; ++i) {
        const retk_basic_block_t *b = &a->blocks[i];
        size_t e;

        for (e = 0; e < b->edge_count; ++e) {
            if (b->edges[e].kind != RETK_EDGE_CONDITIONAL) {
                continue;
            }
            st = retk_agent_add_finding(engine, RETK_FINDING_BRANCH, b->start,
                                        0.6, "conditional branch", "cfg-edge",
                                        b->function);
            if (st != RETK_OK) {
                return st;
            }
            break;
        }
    }
    return RETK_OK;
}

static retk_status_t phase_investigate(retk_agent_engine_t *engine)
{
    retk_signature_t signature;
    uint64_t *hits = NULL;
    size_t count = 0;
    size_t i;
    retk_status_t st;

    st = retk_signature_parse("e8 ?? ?? ?? ??", &signature);
    if (st != RETK_OK) {
        return st;
    }
    st = retk_analysis_scan_signature(engine->analysis, &signature,
                                       &hits, &count);
    if (st != RETK_OK) {
        return st;
    }
    retk_budget_charge(&engine->budget, 0u, 0u, (uint64_t)count * 8u);
    for (i = 0; i < count && i < 64u &&
                engine->finding_count < (size_t)RETK_AGENT_MAX_FINDINGS; ++i) {
        st = retk_agent_add_finding(engine, RETK_FINDING_PATTERN, hits[i],
                                    0.4, "call rel32 pattern", "byte-signature",
                                    0u);
        if (st != RETK_OK) {
            break;
        }
    }
    retk_signature_free(hits);
    return st;
}

retk_status_t retk_agent_step(retk_agent_engine_t *engine, uint64_t now_ms)
{
    retk_status_t st;

    if (engine == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (engine->phase == RETK_PHASE_DONE) {
        return RETK_OK;
    }
    if (!retk_budget_allow(&engine->budget, now_ms)) {
        return RETK_E_CANCELLED;
    }

    switch (engine->phase) {
    case RETK_PHASE_RECON:       st = phase_recon(engine); break;
    case RETK_PHASE_MAP:         st = phase_map(engine); break;
    case RETK_PHASE_ANALYZE:     st = phase_analyze(engine); break;
    case RETK_PHASE_INVESTIGATE: st = phase_investigate(engine); break;
    case RETK_PHASE_RECONSTRUCT: st = RETK_OK; break; /* caller-supplied only */
    case RETK_PHASE_REPORT:
        engine->report_ready = 1;
        st = RETK_OK;
        break;
    case RETK_PHASE_DONE:
    default:
        st = RETK_OK;
        break;
    }
    if (st != RETK_OK) {
        return st;
    }
    retk_budget_charge(&engine->budget, 1u, 0u, 0u);
    engine->phase = retk_agent_next_phase(engine->phase);
    return RETK_OK;
}

retk_status_t retk_agent_run(retk_agent_engine_t *engine, uint64_t now_ms)
{
    retk_status_t st;

    if (engine == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    while (engine->phase != RETK_PHASE_DONE) {
        st = retk_agent_step(engine, now_ms);
        if (st != RETK_OK) {
            return st;
        }
    }
    return RETK_OK;
}
