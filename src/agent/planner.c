#include "internal/agent_internal.h"

const char *retk_agent_phase_name(retk_agent_phase_t phase)
{
    switch (phase) {
    case RETK_PHASE_RECON:       return "reconnaissance";
    case RETK_PHASE_MAP:         return "mapping";
    case RETK_PHASE_ANALYZE:     return "analysis";
    case RETK_PHASE_INVESTIGATE: return "investigation";
    case RETK_PHASE_RECONSTRUCT: return "reconstruction";
    case RETK_PHASE_REPORT:      return "report";
    case RETK_PHASE_DONE:        return "done";
    default:                     return "unknown";
    }
}

retk_agent_phase_t retk_agent_next_phase(retk_agent_phase_t phase)
{
    switch (phase) {
    case RETK_PHASE_RECON:       return RETK_PHASE_MAP;
    case RETK_PHASE_MAP:         return RETK_PHASE_ANALYZE;
    case RETK_PHASE_ANALYZE:     return RETK_PHASE_INVESTIGATE;
    case RETK_PHASE_INVESTIGATE: return RETK_PHASE_RECONSTRUCT;
    case RETK_PHASE_RECONSTRUCT: return RETK_PHASE_REPORT;
    case RETK_PHASE_REPORT:      return RETK_PHASE_DONE;
    case RETK_PHASE_DONE:
    default:                     return RETK_PHASE_DONE;
    }
}
