#include "internal/analysis_internal.h"

static const retk_insn_t *last_insn(const retk_analysis_t *a,
                                    const retk_basic_block_t *b)
{
    size_t i;

    for (i = 0; i < a->insn_count; ++i) {
        const retk_insn_t *insn = &a->insns[i];

        if (insn->address >= b->start && insn->address < b->end &&
            insn->address + insn->size <= b->end &&
            (i + 1u >= a->insn_count || a->insns[i + 1u].address >= b->end)) {
            return insn;
        }
    }
    return NULL;
}

static retk_status_t add_fallthrough(retk_analysis_t *a,
                                     const retk_basic_block_t *b)
{
    const retk_basic_block_t *next = retk_store_block_by_start(a, b->end);

    if (next == NULL || next->function != b->function) {
        return RETK_OK;
    }
    return retk_store_add_edge(a, b->id, next->id, RETK_EDGE_FALLTHROUGH);
}

retk_status_t retk_analysis_build_cfg(retk_analysis_t *a)
{
    size_t i;

    if (a == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (a->cfg_done) {
        return RETK_OK;
    }
    if (!a->blocks_done) {
        retk_status_t st = retk_analysis_build_blocks(a);

        if (st != RETK_OK) {
            return st;
        }
    }

    for (i = 0; i < a->block_count; ++i) {
        const retk_basic_block_t *b = &a->blocks[i];
        const retk_insn_t *insn = last_insn(a, b);
        uint64_t target;
        retk_status_t st;

        if (insn == NULL) {
            continue;
        }
        if (insn->opcode == RETK_OP_RET) {
            st = retk_store_add_edge(a, b->id, RETK_BLOCK_ID_EXIT,
                                     RETK_EDGE_RETURN);
            if (st != RETK_OK) {
                return st;
            }
            continue;
        }
        if (retk_insn_target(insn, &target)) {
            const retk_basic_block_t *dst =
                retk_store_block_by_start(a, target);

            if (dst != NULL && dst->function == b->function) {
                retk_edge_kind_t kind = RETK_EDGE_JUMP;

                if (insn->opcode == RETK_OP_CALL) {
                    kind = RETK_EDGE_CALL;
                } else if (insn->opcode == RETK_OP_JCC) {
                    kind = RETK_EDGE_CONDITIONAL;
                }
                st = retk_store_add_edge(a, b->id, dst->id, kind);
                if (st != RETK_OK) {
                    return st;
                }
            }
        }
        if (insn->opcode != RETK_OP_JMP) {
            st = add_fallthrough(a, b);
            if (st != RETK_OK) {
                return st;
            }
        }
    }
    a->cfg_done = 1;
    return RETK_OK;
}
