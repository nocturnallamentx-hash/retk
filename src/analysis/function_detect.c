#include "internal/analysis_internal.h"

#include <stdlib.h>

typedef struct {
    uint64_t address;
    uint32_t flags;
} entry_t;

static int entry_cmp(const void *lhs, const void *rhs)
{
    const entry_t *a = (const entry_t *)lhs;
    const entry_t *b = (const entry_t *)rhs;

    if (a->address < b->address) { return -1; }
    if (a->address > b->address) { return 1; }
    return 0;
}

static int is_prologue(const retk_analysis_t *a, size_t i)
{
    const retk_insn_t *insn;

    if (i + 1u >= a->insn_count) {
        return 0;
    }
    insn = &a->insns[i];
    if (insn->opcode != RETK_OP_PUSH || insn->operand_count < 1u ||
        insn->operands[0].kind != RETK_OPERAND_REG) {
        return 0;
    }
    {
        const retk_insn_t *next = &a->insns[i + 1u];

        return next->opcode == RETK_OP_MOV && next->operand_count >= 2u &&
               next->operands[0].kind == RETK_OPERAND_REG &&
               next->operands[1].kind == RETK_OPERAND_REG &&
               next->operands[0].reg_id == insn->operands[0].reg_id &&
               next->operands[1].reg_id != insn->operands[0].reg_id;
    }
}

static retk_status_t add_entry(entry_t **entries, size_t *count, size_t *cap,
                               uint64_t address, uint32_t flags)
{
    size_t i;

    if (*count >= (size_t)RETK_ANALYSIS_MAX_ITEMS) {
        return RETK_E_OUT_OF_MEMORY;
    }
    for (i = 0; i < *count; ++i) {
        if ((*entries)[i].address == address) {
            (*entries)[i].flags |= flags;
            return RETK_OK;
        }
    }
    if (*count == *cap) {
        size_t next = *cap == 0u ? 16u : *cap * 2u;
        entry_t *grown = (entry_t *)realloc(*entries,
                                            next * sizeof(**entries));

        if (grown == NULL) {
            return RETK_E_OUT_OF_MEMORY;
        }
        *entries = grown;
        *cap = next;
    }
    (*entries)[*count].address = address;
    (*entries)[*count].flags = flags;
    ++*count;
    return RETK_OK;
}

retk_status_t retk_analysis_detect_functions(retk_analysis_t *a)
{
    entry_t *entries = NULL;
    size_t count = 0;
    size_t cap = 0;
    size_t i;
    retk_status_t status = RETK_OK;

    if (a == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (a->functions_done) {
        return RETK_OK;
    }
    if (a->insn_count == 0u) {
        a->functions_done = 1;
        return RETK_OK;
    }

    status = add_entry(&entries, &count, &cap, a->insns[0].address,
                       RETK_FUNC_FLAG_ENTRY);
    if (status != RETK_OK) {
        goto done;
    }

    for (i = 0; i < a->insn_count; ++i) {
        uint64_t target;

        if (retk_insn_target(&a->insns[i], &target) &&
            a->insns[i].opcode == RETK_OP_CALL) {
            status = add_entry(&entries, &count, &cap, target,
                               RETK_FUNC_FLAG_CALL_TARGET);
            if (status != RETK_OK) {
                goto done;
            }
        }
        if (is_prologue(a, i)) {
            status = add_entry(&entries, &count, &cap,
                               a->insns[i].address,
                               RETK_FUNC_FLAG_PROLOGUE);
            if (status != RETK_OK) {
                goto done;
            }
        }
    }

    qsort(entries, count, sizeof(*entries), entry_cmp);
    for (i = 0; i < count; ++i) {
        const retk_insn_t *at = retk_store_insn_at(a, entries[i].address);
        uint64_t end;

        if (at == NULL) {
            continue; /* call target outside the decoded range */
        }
        end = i + 1u < count ? entries[i + 1u].address
                             : a->insns[a->insn_count - 1u].address +
                                   a->insns[a->insn_count - 1u].size;
        if (end <= entries[i].address) {
            continue;
        }
        status = retk_store_add_function(a, entries[i].address, end,
                                         entries[i].flags);
        if (status != RETK_OK) {
            goto done;
        }
    }
    a->functions_done = 1;

done:
    free(entries);
    return status;
}
