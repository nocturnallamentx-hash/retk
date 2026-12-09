#include "internal/agent_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    char *data;
    size_t cap;
    size_t used;
    int overflow;
} report_buf_t;

static void put(report_buf_t *o, const char *text)
{
    size_t n = strlen(text);

    if (o->cap == 0u || o->used >= o->cap - 1u ||
        n > o->cap - 1u - o->used) {
        o->overflow = 1;
        return;
    }
    memcpy(o->data + o->used, text, n);
    o->used += n;
    o->data[o->used] = '\0';
}

static void putf(report_buf_t *o, const char *fmt, ...)
{
    char temp[160];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(temp, sizeof(temp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(temp)) {
        o->overflow = 1;
        return;
    }
    put(o, temp);
}

static void put_json_string(report_buf_t *o, const char *text)
{
    const unsigned char *p = (const unsigned char *)text;

    put(o, "\"");
    while (*p != '\0') {
        char escape[8];

        switch (*p) {
        case '"':  put(o, "\\\""); break;
        case '\\': put(o, "\\\\"); break;
        case '\n': put(o, "\\n"); break;
        case '\r': put(o, "\\r"); break;
        case '\t': put(o, "\\t"); break;
        default:
            if (*p < 0x20u) {
                (void)snprintf(escape, sizeof(escape), "\\u%04x",
                               (unsigned int)*p);
                put(o, escape);
            } else {
                escape[0] = (char)*p;
                escape[1] = '\0';
                put(o, escape);
            }
            break;
        }
        ++p;
    }
    put(o, "\"");
}

static const char *type_name(retk_finding_type_t type)
{
    switch (type) {
    case RETK_FINDING_FUNCTION:   return "function";
    case RETK_FINDING_XREF:       return "xref";
    case RETK_FINDING_BRANCH:     return "branch";
    case RETK_FINDING_CYCLE:      return "cycle";
    case RETK_FINDING_PATTERN:    return "pattern";
    case RETK_FINDING_PSEUDOCODE: return "pseudocode";
    default:                      return "other";
    }
}

static const char *status_name(retk_finding_status_t status)
{
    switch (status) {
    case RETK_FINDING_CONFIRMED: return "confirmed";
    case RETK_FINDING_REJECTED:  return "rejected";
    case RETK_FINDING_PROPOSED:
    default:                     return "proposed";
    }
}

retk_status_t retk_agent_report(const retk_agent_engine_t *engine,
                                char *buf, size_t cap, size_t *used)
{
    report_buf_t o;
    size_t i;

    if (used == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *used = 0;
    if (engine == NULL || buf == NULL || cap == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    buf[0] = '\0';
    o.data = buf;
    o.cap = cap;
    o.used = 0;
    o.overflow = 0;

    put(&o, "{\"phase\":");
    put_json_string(&o, retk_agent_phase_name(engine->phase));
    put(&o, ",\"ready\":");
    put(&o, engine->report_ready ? "true" : "false");
    put(&o, ",\"findings\":[");
    for (i = 0; i < engine->finding_count; ++i) {
        const retk_finding_t *f = &engine->findings[i];

        put(&o, i == 0u ? "{" : ",{");
        putf(&o, "\"id\":%llu,\"type\":", (unsigned long long)f->id);
        put_json_string(&o, type_name(f->type));
        putf(&o, ",\"address\":\"0x%llx\",\"confidence\":%.2f,\"status\":",
             (unsigned long long)f->address, f->confidence);
        put_json_string(&o, status_name(f->status));
        put(&o, ",\"summary\":");
        put_json_string(&o, f->summary);
        put(&o, ",\"evidence\":[");
        {
            size_t e;

            for (e = 0; e < f->evidence_count; ++e) {
                put(&o, e == 0u ? "" : ",");
                put_json_string(&o, f->evidence[e]);
            }
        }
        put(&o, "],\"related_functions\":[");
        {
            size_t r;

            for (r = 0; r < f->related_count; ++r) {
                putf(&o, "%s%llu", r == 0u ? "" : ",",
                     (unsigned long long)f->related[r]);
            }
        }
        put(&o, "]}");
    }
    putf(&o, "],\"budget\":{\"steps\":%u,\"emulations\":%u,\"memory\":%llu}}\n",
         engine->budget.steps, engine->budget.emulations,
         (unsigned long long)engine->budget.memory_used);
    if (o.overflow) {
        return RETK_E_OUT_OF_MEMORY;
    }
    *used = o.used;
    return RETK_OK;
}
