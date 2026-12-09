#ifndef RETK_AGENT_INTERNAL_H
#define RETK_AGENT_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include <retk/retk.h>

#include "../../analysis/internal/analysis_internal.h"

#define RETK_AGENT_MAX_FINDINGS 4096u
#define RETK_AGENT_MAX_EVIDENCE 8u
#define RETK_AGENT_MAX_RELATED 8u
#define RETK_AGENT_TEXT_MAX 128u

typedef uint64_t retk_finding_id_t;

typedef enum {
    RETK_FINDING_FUNCTION = 0,
    RETK_FINDING_XREF,
    RETK_FINDING_BRANCH,
    RETK_FINDING_CYCLE,
    RETK_FINDING_PATTERN,
    RETK_FINDING_PSEUDOCODE
} retk_finding_type_t;

typedef enum {
    RETK_FINDING_PROPOSED = 0,
    RETK_FINDING_CONFIRMED,
    RETK_FINDING_REJECTED
} retk_finding_status_t;

typedef struct {
    retk_finding_id_t id;
    retk_finding_type_t type;
    uint64_t address;
    double confidence;
    retk_finding_status_t status;
    char summary[RETK_AGENT_TEXT_MAX];
    char evidence[RETK_AGENT_MAX_EVIDENCE][RETK_AGENT_TEXT_MAX];
    size_t evidence_count;
    uint64_t related[RETK_AGENT_MAX_RELATED];
    size_t related_count;
} retk_finding_t;

typedef struct {
    uint32_t timeout_ms;
    uint32_t max_steps;
    uint32_t max_depth;
    uint32_t max_emulations;
    uint64_t max_memory_bytes;
} retk_budget_limits_t;

typedef struct {
    uint64_t deadline_ms;
    uint32_t steps;
    uint32_t max_steps;
    uint32_t depth;
    uint32_t max_depth;
    uint32_t emulations;
    uint32_t max_emulations;
    uint64_t memory_used;
    uint64_t max_memory_bytes;
} retk_budget_t;

typedef enum {
    RETK_PHASE_RECON = 0,
    RETK_PHASE_MAP,
    RETK_PHASE_ANALYZE,
    RETK_PHASE_INVESTIGATE,
    RETK_PHASE_RECONSTRUCT,
    RETK_PHASE_REPORT,
    RETK_PHASE_DONE
} retk_agent_phase_t;

typedef struct {
    retk_analysis_t *analysis;
    retk_budget_t budget;
    retk_finding_t *findings;
    size_t finding_count;
    size_t finding_cap;
    retk_finding_id_t next_finding_id;
    retk_agent_phase_t phase;
    int report_ready;
} retk_agent_engine_t;

retk_status_t retk_budget_init(retk_budget_t *budget, uint64_t now_ms,
                               const retk_budget_limits_t *limits);
int retk_budget_allow(const retk_budget_t *budget, uint64_t now_ms);
void retk_budget_charge(retk_budget_t *budget, uint32_t steps,
                        uint32_t emulations, uint64_t memory_bytes);

retk_status_t retk_agent_create(const retk_insn_t *insns, size_t count,
                                const retk_budget_limits_t *limits,
                                uint64_t now_ms,
                                retk_agent_engine_t **out);
void retk_agent_destroy(retk_agent_engine_t *engine);
const char *retk_agent_phase_name(retk_agent_phase_t phase);
retk_agent_phase_t retk_agent_next_phase(retk_agent_phase_t phase);
retk_status_t retk_agent_step(retk_agent_engine_t *engine, uint64_t now_ms);
retk_status_t retk_agent_run(retk_agent_engine_t *engine, uint64_t now_ms);
retk_status_t retk_agent_add_finding(retk_agent_engine_t *engine,
                                     retk_finding_type_t type,
                                     uint64_t address, double confidence,
                                     const char *summary,
                                     const char *evidence,
                                     uint64_t related);
/* Only the caller can supply pseudocode; the engine never spawns a sidecar. */
retk_status_t retk_agent_add_related(retk_agent_engine_t *engine,
                                     retk_finding_id_t id, uint64_t related);
retk_status_t retk_agent_attach_pseudocode(retk_agent_engine_t *engine,
                                           uint64_t address,
                                           const char *text, double confidence,
                                           const char *origin);
retk_status_t retk_agent_report(const retk_agent_engine_t *engine,
                                char *buf, size_t cap, size_t *used);

/* M2 entry point called by Fatia A's analyze command. */
retk_status_t retk_lane_b_analyze_json(retk_context_t *ctx,
                                       retk_binary_t *binary, uint64_t va,
                                       size_t count, char *buf, size_t cap,
                                       size_t *used);

#endif /* RETK_AGENT_INTERNAL_H */
