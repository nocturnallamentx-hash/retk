#ifndef RETK_CAPSTONE_BRIDGE_INTERNAL_H
#define RETK_CAPSTONE_BRIDGE_INTERNAL_H

#include <capstone/capstone.h>

#include "disasm_internal.h"

/* Only these three translation units include Capstone: capstone_backend.c,
   ir_lower.c and operand.c. Nothing above this header sees a cs_* type. */
retk_status_t retk_ir_lower(const retk_arch_descriptor_t *arch, csh handle,
                            const cs_insn *insn, retk_insn_t *out);
retk_status_t retk_ir_lower_operand(const retk_arch_descriptor_t *arch,
                                    csh handle, const cs_insn *insn,
                                    uint8_t index, retk_operand_t *out);
retk_status_t retk_ir_operand_count(const retk_arch_descriptor_t *arch,
                                    const cs_insn *insn, uint8_t *out,
                                    int *out_truncated);

#endif /* RETK_CAPSTONE_BRIDGE_INTERNAL_H */
