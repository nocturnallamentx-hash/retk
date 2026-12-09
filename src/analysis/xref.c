#include "../disasm/internal/disasm_internal.h"

#include "arch/internal/arch_internal.h"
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
                const retk_operand_t *mem = &insn->operands[op];
                uint64_t mem_target = 0u;
                uint16_t reg;

                if (mem->kind != RETK_OPERAND_MEM) {
                    continue;
                }
                /* RIP-relative and absolute displacements are resolved at
                   decode time: the effective address does not depend on
                   runtime state. Indexed or register-based forms stay at 0
                   and are reported as dynamic by the CLI and the JSON
                   export. */
                if (mem->base_reg == RETK_REG_X86_RIP && mem->index_reg == 0u) {
                    mem_target = insn->address + insn->size +
                                 (uint64_t)mem->disp;
                } else if (mem->base_reg == 0u && mem->index_reg == 0u) {
                    mem_target = (uint64_t)mem->disp;
                }
                reg = mem->base_reg;
                if (reg == 0u) {
                    reg = mem->index_reg;
                }
                st = retk_store_add_xref(
                    a, insn->address, mem_target,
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
