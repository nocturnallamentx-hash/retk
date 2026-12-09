#include "internal/analysis_internal.h"

#include <stdlib.h>

static int is_control_flow(const retk_insn_t *insn)
{
    return insn->opcode == RETK_OP_JMP || insn->opcode == RETK_OP_JCC ||
           insn->opcode == RETK_OP_CALL || insn->opcode == RETK_OP_RET;
}

static int leader_cmp(const void *lhs, const void *rhs)
{
    uint64_t a = *(const uint64_t *)lhs;
    uint64_t b = *(const uint64_t *)rhs;

    return a < b ? -1 : (a > b ? 1 : 0);
}

static retk_status_t add_leader(uint64_t **leaders, size_t *count,
                                size_t *cap, uint64_t address)
{
    size_t i;

    for (i = 0; i < *count; ++i) {
        if ((*leaders)[i] == address) {
            return RETK_OK;
        }
    }
    if (*count == *cap) {
        size_t next = *cap == 0u ? 8u : *cap * 2u;
        uint64_t *grown = (uint64_t *)realloc(*leaders,
                                              next * sizeof(**leaders));

        if (grown == NULL) {
            return RETK_E_OUT_OF_MEMORY;
        }
        *leaders = grown;
        *cap = next;
    }
    (*leaders)[(*count)++] = address;
    return RETK_OK;
}

retk_status_t retk_analysis_build_blocks(retk_analysis_t *a)
{
    size_t f;

    if (a == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (a->blocks_done) {
        return RETK_OK;
    }
    if (!a->functions_done) {
        retk_status_t st = retk_analysis_detect_functions(a);

        if (st != RETK_OK) {
            return st;
        }
    }

    for (f = 0; f < a->function_count; ++f) {
        uint64_t *leaders = NULL;
        size_t count = 0;
        size_t cap = 0;
        size_t i;
        retk_status_t st = RETK_OK;

        st = add_leader(&leaders, &count, &cap, a->functions[f].start);
        if (st != RETK_OK) {
            free(leaders);
            return st;
        }

        for (i = 0; i < a->insn_count; ++i) {
            const retk_insn_t *insn = &a->insns[i];
            uint64_t target;
            uint64_t next;

            if (insn->address < a->functions[f].start ||
                insn->address >= a->functions[f].end) {
                continue;
            }
            next = insn->address + insn->size;
            if (is_control_flow(insn) && next < a->functions[f].end) {
                st = add_leader(&leaders, &count, &cap, next);
                if (st != RETK_OK) {
                    goto next_function;
                }
            }
            if ((insn->opcode == RETK_OP_JMP ||
                 insn->opcode == RETK_OP_JCC) &&
                retk_insn_target(insn, &target) &&
                target >= a->functions[f].start &&
                target < a->functions[f].end) {
                st = add_leader(&leaders, &count, &cap, target);
                if (st != RETK_OK) {
                    goto next_function;
                }
            }
        }

        qsort(leaders, count, sizeof(*leaders), leader_cmp);
        for (i = 0; i < count; ++i) {
            uint64_t end = i + 1u < count ? leaders[i + 1u]
                                          : a->functions[f].end;

            if (end <= leaders[i]) {
                continue;
            }
            st = retk_store_add_block(a, a->functions[f].id, leaders[i], end,
                                      NULL);
            if (st != RETK_OK) {
                goto next_function;
            }
        }

next_function:
        free(leaders);
        if (st != RETK_OK) {
            return st;
        }
    }
    a->blocks_done = 1;
    return RETK_OK;
}
