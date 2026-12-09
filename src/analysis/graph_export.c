#include "internal/analysis_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    char *data;
    size_t cap;
    size_t used;
    int overflow;
} out_buf_t;

static void put(out_buf_t *o, const char *text)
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

static void putf(out_buf_t *o, const char *fmt, ...)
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

static const char *edge_name(retk_edge_kind_t kind)
{
    switch (kind) {
    case RETK_EDGE_FALLTHROUGH: return "fallthrough";
    case RETK_EDGE_JUMP:        return "jump";
    case RETK_EDGE_CONDITIONAL: return "conditional";
    case RETK_EDGE_CALL:        return "call";
    case RETK_EDGE_RETURN:      return "return";
    default:                    return "other";
    }
}

static const char *xref_name(retk_xref_kind_t kind)
{
    switch (kind) {
    case RETK_XREF_CALL:  return "call";
    case RETK_XREF_JUMP:  return "jump";
    case RETK_XREF_READ:  return "read";
    case RETK_XREF_WRITE: return "write";
    default:              return "other";
    }
}

static retk_status_t begin_export(const retk_analysis_t *a, char *buf,
                                  size_t cap, size_t *used, out_buf_t *o)
{
    if (a == NULL || buf == NULL || used == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *used = 0;
    if (cap == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    buf[0] = '\0';
    o->data = buf;
    o->cap = cap;
    o->used = 0;
    o->overflow = 0;
    return RETK_OK;
}

retk_status_t retk_analysis_export_dot(const retk_analysis_t *a, char *buf,
                                       size_t cap, size_t *used)
{
    out_buf_t o;
    retk_status_t st = begin_export(a, buf, cap, used, &o);
    size_t i;
    size_t b;

    if (st != RETK_OK) {
        return st;
    }
    put(&o, "digraph retk {\n");
    for (i = 0; i < a->block_count; ++i) {
        putf(&o, "  b%llu [label=\"0x%llx\"];\n",
             (unsigned long long)a->blocks[i].id,
             (unsigned long long)a->blocks[i].start);
    }
    for (b = 0; b < a->block_count; ++b) {
        const retk_basic_block_t *block = &a->blocks[b];

        for (i = 0; i < block->edge_count; ++i) {
            const retk_cfg_edge_t *e = &block->edges[i];

            if (e->to == RETK_BLOCK_ID_EXIT) {
                putf(&o, "  b%llu -> exit [label=\"%s\"];\n",
                     (unsigned long long)e->from, edge_name(e->kind));
            } else {
                putf(&o, "  b%llu -> b%llu [label=\"%s\"];\n",
                     (unsigned long long)e->from,
                     (unsigned long long)e->to, edge_name(e->kind));
            }
        }
    }
    for (i = 0; i < a->call_count; ++i) {
        const retk_call_edge_t *c = &a->calls[i];

        putf(&o, "  f%llu -> f%llu [label=\"call@0x%llx\"];\n",
             (unsigned long long)c->caller, (unsigned long long)c->callee,
             (unsigned long long)c->site);
    }
    put(&o, "}\n");
    if (o.overflow) {
        return RETK_E_OUT_OF_MEMORY;
    }
    *used = o.used;
    return RETK_OK;
}

retk_status_t retk_analysis_export_json(const retk_analysis_t *a, char *buf,
                                        size_t cap, size_t *used)
{
    out_buf_t o;
    retk_status_t st = begin_export(a, buf, cap, used, &o);
    size_t i;
    size_t b;
    int first_edge = 1;

    if (st != RETK_OK) {
        return st;
    }
    put(&o, "{\"functions\":[");
    for (i = 0; i < a->function_count; ++i) {
        const retk_function_t *f = &a->functions[i];

        putf(&o, "%s{\"id\":%llu,\"start\":\"0x%llx\","
                 "\"end\":\"0x%llx\",\"flags\":%u}",
             i == 0u ? "" : ",", (unsigned long long)f->id,
             (unsigned long long)f->start, (unsigned long long)f->end,
             f->flags);
    }
    put(&o, "],\"blocks\":[");
    for (i = 0; i < a->block_count; ++i) {
        const retk_basic_block_t *blk = &a->blocks[i];

        putf(&o, "%s{\"id\":%llu,\"function\":%llu,"
                 "\"start\":\"0x%llx\",\"end\":\"0x%llx\"}",
             i == 0u ? "" : ",", (unsigned long long)blk->id,
             (unsigned long long)blk->function,
             (unsigned long long)blk->start,
             (unsigned long long)blk->end);
    }
    put(&o, "],\"edges\":[");
    for (b = 0; b < a->block_count; ++b) {
        const retk_basic_block_t *blk = &a->blocks[b];

        for (i = 0; i < blk->edge_count; ++i) {
            const retk_cfg_edge_t *e = &blk->edges[i];

            putf(&o, "%s{\"from\":%llu,\"to\":%llu,\"kind\":\"%s\"}",
                 first_edge ? "" : ",", (unsigned long long)e->from,
                 (unsigned long long)e->to, edge_name(e->kind));
            first_edge = 0;
        }
    }
    put(&o, "],\"xrefs\":[");
    for (i = 0; i < a->xref_count; ++i) {
        const retk_xref_t *x = &a->xrefs[i];

        putf(&o, "%s{\"from\":\"0x%llx\",", i == 0u ? "" : ",",
             (unsigned long long)x->from);
        if (x->to != 0u) {
            putf(&o, "\"to\":\"0x%llx\",", (unsigned long long)x->to);
        } else {
            put(&o, "\"to\":null,");
        }
        putf(&o, "\"kind\":\"%s\",\"reg\":%u}", xref_name(x->kind),
             (unsigned int)x->reg_id);
    }
    put(&o, "],\"calls\":[");
    for (i = 0; i < a->call_count; ++i) {
        const retk_call_edge_t *c = &a->calls[i];

        putf(&o, "%s{\"from\":%llu,\"to\":%llu,\"site\":\"0x%llx\"}",
             i == 0u ? "" : ",", (unsigned long long)c->caller,
             (unsigned long long)c->callee, (unsigned long long)c->site);
    }
    put(&o, "]}\n");
    if (o.overflow) {
        return RETK_E_OUT_OF_MEMORY;
    }
    *used = o.used;
    return RETK_OK;
}
