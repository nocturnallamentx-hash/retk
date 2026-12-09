#include "../disasm/internal/disasm_internal.h"

#include "internal/analysis_internal.h"

retk_status_t retk_analysis_build_xrefs(retk_analysis_t *a)
{
    size_t i;

    if (a == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (a->xrefs_done) {
        return RETK_OK;
    }

    for (i = 0; i < a->insn_count; ++i) {
        const retk_insn_t *insn = &a->insns[i];
        uint64_t target;
        retk_status_t st;

        if (retk_insn_target(insn, &target)) {
            st = retk_store_add_xref(
                a, insn->address, target,
                insn->opcode == RETK_OP_CALL ? RETK_XREF_CALL : RETK_XREF_JUMP,
                0u);
            if (st != RETK_OK) {
                return st;
            }
        }
        if ((insn->flags & RETK_INSN_FLAG_MEM_READ) != 0u ||
            (insn->flags & RETK_INSN_FLAG_MEM_WRITE) != 0u) {
            uint8_t op;

            for (op = 0; op < insn->operand_count; ++op) {
                uint16_t reg;

                if (insn->operands[op].kind != RETK_OPERAND_MEM) {
                    continue;
                }
                reg = insn->operands[op].base_reg;
                if (reg == 0u) {
                    reg = insn->operands[op].index_reg;
                }
                st = retk_store_add_xref(
                    a, insn->address, 0u,
                    (insn->flags & RETK_INSN_FLAG_MEM_WRITE) != 0u
                        ? RETK_XREF_WRITE : RETK_XREF_READ,
                    reg);
                if (st != RETK_OK) {
                    return st;
                }
            }
        }
    }
    a->xrefs_done = 1;
    return RETK_OK;
}
