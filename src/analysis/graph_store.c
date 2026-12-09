#include "internal/analysis_internal.h"

#include <stdlib.h>
#include <string.h>

static int grow(void **items, size_t *cap, size_t need, size_t item_size)
{
    size_t next;
    void *p;

    if (need <= *cap) {
        return 1;
    }
    next = *cap == 0u ? 16u : *cap * 2u;
    while (next < need) {
        next *= 2u;
    }
    if (next > (size_t)RETK_ANALYSIS_MAX_ITEMS) {
        next = (size_t)RETK_ANALYSIS_MAX_ITEMS;
    }
    if (next < need || next > SIZE_MAX / item_size) {
        return 0;
    }
    p = realloc(*items, next * item_size);
    if (p == NULL) {
        return 0;
    }
    *items = p;
    *cap = next;
    return 1;
}

retk_status_t retk_analysis_create(const retk_insn_t *insns, size_t count,
                                   uint64_t image_base,
                                   retk_analysis_t **out)
{
    retk_analysis_t *a;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (count > (size_t)RETK_ANALYSIS_MAX_ITEMS ||
        (count > 0u && insns == NULL)) {
        return RETK_E_INVALID_ARGUMENT;
    }

    a = (retk_analysis_t *)calloc(1, sizeof(*a));
    if (a == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    if (count > 0u) {
        a->insns = (retk_insn_t *)malloc(count * sizeof(*a->insns));
        if (a->insns == NULL) {
            free(a);
            return RETK_E_OUT_OF_MEMORY;
        }
        memcpy(a->insns, insns, count * sizeof(*a->insns));
    }
    a->insn_count = count;
    a->image_base = image_base;
    a->next_func_id = 1u;
    a->next_block_id = 1u;
    *out = a;
    return RETK_OK;
}

void retk_analysis_destroy(retk_analysis_t *a)
{
    size_t i;

    if (a == NULL) {
        return;
    }
    for (i = 0; i < a->block_count; ++i) {
        free(a->blocks[i].edges);
    }
    free(a->blocks);
    free(a->functions);
    free(a->xrefs);
    free(a->calls);
    free(a->insns);
    free(a);
}

retk_status_t retk_store_add_function(retk_analysis_t *a, uint64_t start,
                                      uint64_t end, uint32_t flags)
{
    retk_function_t *f;

    if (a == NULL || start >= end) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (!grow((void **)&a->functions, &a->function_cap,
              a->function_count + 1u, sizeof(*a->functions))) {
        return RETK_E_OUT_OF_MEMORY;
    }
    f = &a->functions[a->function_count++];
    f->id = a->next_func_id++;
    f->start = start;
    f->end = end;
    f->flags = flags;
    return RETK_OK;
}

retk_status_t retk_store_add_block(retk_analysis_t *a, retk_func_id_t function,
                                   uint64_t start, uint64_t end,
                                   retk_block_id_t *out_id)
{
    retk_basic_block_t *b;

    if (a == NULL || start >= end) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (!grow((void **)&a->blocks, &a->block_cap, a->block_count + 1u,
              sizeof(*a->blocks))) {
        return RETK_E_OUT_OF_MEMORY;
    }
    b = &a->blocks[a->block_count++];
    memset(b, 0, sizeof(*b));
    b->id = a->next_block_id++;
    b->function = function;
    b->start = start;
    b->end = end;
    if (out_id != NULL) {
        *out_id = b->id;
    }
    return RETK_OK;
}

retk_status_t retk_store_add_edge(retk_analysis_t *a, retk_block_id_t from,
                                  retk_block_id_t to, retk_edge_kind_t kind)
{
    retk_basic_block_t *b;
    size_t i;

    b = retk_store_block_mut_by_id(a, from);
    if (b == NULL || to == RETK_BLOCK_ID_INVALID) {
        return RETK_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < b->edge_count; ++i) {
        if (b->edges[i].to == to && b->edges[i].kind == kind) {
            return RETK_OK;
        }
    }
    if (!grow((void **)&b->edges, &b->edge_cap, b->edge_count + 1u,
              sizeof(*b->edges))) {
        return RETK_E_OUT_OF_MEMORY;
    }
    b->edges[b->edge_count].from = from;
    b->edges[b->edge_count].to = to;
    b->edges[b->edge_count].kind = kind;
    ++b->edge_count;
    return RETK_OK;
}

retk_status_t retk_store_add_xref(retk_analysis_t *a, uint64_t from,
                                  uint64_t to, retk_xref_kind_t kind,
                                  uint16_t reg_id)
{
    size_t i;

    if (a == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < a->xref_count; ++i) {
        const retk_xref_t *x = &a->xrefs[i];

        if (x->from == from && x->to == to && x->kind == kind &&
            x->reg_id == reg_id) {
            return RETK_OK;
        }
    }
    if (!grow((void **)&a->xrefs, &a->xref_cap, a->xref_count + 1u,
              sizeof(*a->xrefs))) {
        return RETK_E_OUT_OF_MEMORY;
    }
    a->xrefs[a->xref_count].from = from;
    a->xrefs[a->xref_count].to = to;
    a->xrefs[a->xref_count].kind = kind;
    a->xrefs[a->xref_count].reg_id = reg_id;
    ++a->xref_count;
    return RETK_OK;
}

retk_status_t retk_store_add_call(retk_analysis_t *a, retk_func_id_t caller,
                                  retk_func_id_t callee, uint64_t site)
{
    size_t i;

    if (a == NULL || caller == 0u || callee == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < a->call_count; ++i) {
        const retk_call_edge_t *c = &a->calls[i];

        if (c->caller == caller && c->callee == callee && c->site == site) {
            return RETK_OK;
        }
    }
    if (!grow((void **)&a->calls, &a->call_cap, a->call_count + 1u,
              sizeof(*a->calls))) {
        return RETK_E_OUT_OF_MEMORY;
    }
    a->calls[a->call_count].caller = caller;
    a->calls[a->call_count].callee = callee;
    a->calls[a->call_count].site = site;
    ++a->call_count;
    return RETK_OK;
}

const retk_basic_block_t *retk_store_block_by_start(const retk_analysis_t *a,
                                                    uint64_t start)
{
    size_t lo, hi;

    if (a == NULL) {
        return NULL;
    }
    lo = 0;
    hi = a->block_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;

        if (a->blocks[mid].start < start) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    if (lo < a->block_count && a->blocks[lo].start == start) {
        return &a->blocks[lo];
    }
    return NULL;
}

retk_basic_block_t *retk_store_block_mut_by_id(retk_analysis_t *a,
                                               retk_block_id_t id)
{
    size_t i;

    if (a == NULL || id == RETK_BLOCK_ID_INVALID) {
        return NULL;
    }
    for (i = 0; i < a->block_count; ++i) {
        if (a->blocks[i].id == id) {
            return &a->blocks[i];
        }
    }
    return NULL;
}

const retk_basic_block_t *retk_store_block_by_id(const retk_analysis_t *a,
                                                  retk_block_id_t id)
{
    size_t i;

    if (a == NULL || id == RETK_BLOCK_ID_INVALID) {
        return NULL;
    }
    for (i = 0; i < a->block_count; ++i) {
        if (a->blocks[i].id == id) {
            return &a->blocks[i];
        }
    }
    return NULL;
}

const retk_function_t *retk_store_function_at(const retk_analysis_t *a,
                                              uint64_t address)
{
    size_t i;

    if (a == NULL) {
        return NULL;
    }
    for (i = 0; i < a->function_count; ++i) {
        if (address >= a->functions[i].start &&
            address < a->functions[i].end) {
            return &a->functions[i];
        }
    }
    return NULL;
}

const retk_insn_t *retk_store_insn_at(const retk_analysis_t *a,
                                      uint64_t address)
{
    size_t lo, hi;

    if (a == NULL) {
        return NULL;
    }
    lo = 0;
    hi = a->insn_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;

        if (a->insns[mid].address < address) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    if (lo < a->insn_count && a->insns[lo].address == address) {
        return &a->insns[lo];
    }
    return NULL;
}

int retk_insn_target(const retk_insn_t *insn, uint64_t *out)
{
    if (insn == NULL || out == NULL || insn->operand_count == 0u ||
        insn->operands[0].kind != RETK_OPERAND_IMM) {
        return 0;
    }
    if (insn->opcode != RETK_OP_CALL && insn->opcode != RETK_OP_JMP &&
        insn->opcode != RETK_OP_JCC) {
        return 0;
    }
    *out = (uint64_t)insn->operands[0].imm;
    return 1;
}
