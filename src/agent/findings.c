#include "internal/agent_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int grow(retk_finding_t **items, size_t *cap, size_t need)
{
    size_t next;
    retk_finding_t *p;

    if (need <= *cap) {
        return 1;
    }
    next = *cap == 0u ? 16u : *cap * 2u;
    while (next < need) {
        next *= 2u;
    }
    if (next > (size_t)RETK_AGENT_MAX_FINDINGS) {
        next = (size_t)RETK_AGENT_MAX_FINDINGS;
    }
    if (next < need) {
        return 0;
    }
    p = (retk_finding_t *)realloc(*items, next * sizeof(*p));
    if (p == NULL) {
        return 0;
    }
    *items = p;
    *cap = next;
    return 1;
}

retk_status_t retk_agent_add_finding(retk_agent_engine_t *engine,
                                     retk_finding_type_t type,
                                     uint64_t address, double confidence,
                                     const char *summary,
                                     const char *evidence,
                                     uint64_t related)
{
    retk_finding_t *f;
    size_t i;

    if (engine == NULL || summary == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < engine->finding_count; ++i) {
        const retk_finding_t *old = &engine->findings[i];

        if (old->type == type && old->address == address &&
            strcmp(old->summary, summary) == 0) {
            return RETK_OK;
        }
    }
    if (!grow(&engine->findings, &engine->finding_cap,
              engine->finding_count + 1u)) {
        return RETK_E_OUT_OF_MEMORY;
    }
    f = &engine->findings[engine->finding_count++];
    memset(f, 0, sizeof(*f));
    f->id = engine->next_finding_id++;
    f->type = type;
    f->address = address;
    f->confidence = confidence < 0.0 ? 0.0 : (confidence > 1.0 ? 1.0 : confidence);
    f->status = evidence == NULL ? RETK_FINDING_PROPOSED
                                 : RETK_FINDING_CONFIRMED;
    (void)snprintf(f->summary, sizeof(f->summary), "%s", summary);
    if (evidence != NULL) {
        (void)snprintf(f->evidence[0], sizeof(f->evidence[0]), "%s", evidence);
        f->evidence_count = 1u;
    }
    if (related != 0u) {
        f->related[0] = related;
        f->related_count = 1u;
    }
    return RETK_OK;
}

retk_status_t retk_agent_add_related(retk_agent_engine_t *engine,
                                     retk_finding_id_t id, uint64_t related)
{
    size_t i;
    size_t j;

    if (engine == NULL || id == 0u || related == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < engine->finding_count; ++i) {
        retk_finding_t *f = &engine->findings[i];

        if (f->id != id) {
            continue;
        }
        for (j = 0; j < f->related_count; ++j) {
            if (f->related[j] == related) {
                return RETK_OK;
            }
        }
        if (f->related_count >= RETK_AGENT_MAX_RELATED) {
            return RETK_E_OUT_OF_MEMORY;
        }
        f->related[f->related_count++] = related;
        return RETK_OK;
    }
    return RETK_E_NOT_FOUND;
}

retk_status_t retk_agent_attach_pseudocode(retk_agent_engine_t *engine,
                                           uint64_t address,
                                           const char *text, double confidence,
                                           const char *origin)
{
    char summary[RETK_AGENT_TEXT_MAX];

    if (engine == NULL || text == NULL || origin == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    (void)snprintf(summary, sizeof(summary), "pseudocode from %s", origin);
    return retk_agent_add_finding(engine, RETK_FINDING_PSEUDOCODE, address,
                                  confidence, summary, text, 0u);
}
