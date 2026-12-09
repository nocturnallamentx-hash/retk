#include "internal/capstone_bridge_internal.h"

#include <string.h>

static retk_opcode_t opcode_for(const char *m)
{
    if (m == NULL || m[0] == '\0') {
        return RETK_OP_OTHER;
    }
    if (strcmp(m, "mov") == 0 || strcmp(m, "movzx") == 0 ||
        strcmp(m, "movsx") == 0 || strcmp(m, "movsxd") == 0 ||
        strcmp(m, "csel") == 0 || strcmp(m, "csinc") == 0 ||
        strcmp(m, "csinv") == 0 || strcmp(m, "csneg") == 0 ||
        strcmp(m, "mrs") == 0 || strcmp(m, "msr") == 0 ||
        strcmp(m, "sxtb") == 0 || strcmp(m, "sxth") == 0 ||
        strcmp(m, "sxtw") == 0 || strcmp(m, "uxtb") == 0 ||
        strcmp(m, "uxth") == 0 || strcmp(m, "uxtw") == 0) {
        return RETK_OP_MOV;
    }
    if (strcmp(m, "add") == 0 || strcmp(m, "adds") == 0 ||
        strcmp(m, "adc") == 0 || strcmp(m, "adcs") == 0) {
        return RETK_OP_ADD;
    }
    if (strcmp(m, "sub") == 0 || strcmp(m, "subs") == 0 ||
        strcmp(m, "sbc") == 0 || strcmp(m, "sbcs") == 0) {
        return RETK_OP_SUB;
    }
    if (strcmp(m, "mul") == 0 || strcmp(m, "imul") == 0 ||
        strcmp(m, "madd") == 0 || strcmp(m, "msub") == 0) {
        return RETK_OP_MUL;
    }
    if (strcmp(m, "div") == 0 || strcmp(m, "idiv") == 0 ||
        strcmp(m, "sdiv") == 0 || strcmp(m, "udiv") == 0) {
        return RETK_OP_DIV;
    }
    if (strcmp(m, "and") == 0 || strcmp(m, "ands") == 0 ||
        strcmp(m, "bic") == 0 || strcmp(m, "bics") == 0) {
        return RETK_OP_AND;
    }
    if (strcmp(m, "or") == 0 || strcmp(m, "orr") == 0 ||
        strcmp(m, "orn") == 0) {
        return RETK_OP_OR;
    }
    if (strcmp(m, "xor") == 0 || strcmp(m, "eor") == 0 ||
        strcmp(m, "eon") == 0) {
        return RETK_OP_XOR;
    }
    if (strcmp(m, "shl") == 0 || strcmp(m, "sal") == 0) { return RETK_OP_SHL; }
    if (strcmp(m, "shr") == 0 || strcmp(m, "sar") == 0) { return RETK_OP_SHR; }
    if (strcmp(m, "cmp") == 0 || strcmp(m, "cmn") == 0) {
        return RETK_OP_CMP;
    }
    if (strcmp(m, "test") == 0 || strcmp(m, "tst") == 0) {
        return RETK_OP_TEST;
    }
    if (strcmp(m, "lea") == 0 || strcmp(m, "adr") == 0 ||
        strcmp(m, "adrp") == 0) { return RETK_OP_LEA; }
    if (strcmp(m, "push") == 0) { return RETK_OP_PUSH; }
    if (strcmp(m, "pop") == 0) { return RETK_OP_POP; }
    if (strcmp(m, "jmp") == 0 || strcmp(m, "jmpq") == 0) { return RETK_OP_JMP; }
    if (strcmp(m, "call") == 0 || strcmp(m, "callq") == 0) { return RETK_OP_CALL; }
    if (strcmp(m, "ret") == 0 || strcmp(m, "retq") == 0 ||
        strcmp(m, "retn") == 0 || strcmp(m, "retf") == 0 ||
        strcmp(m, "retaa") == 0 || strcmp(m, "retab") == 0) {
        return RETK_OP_RET;
    }
    if (strcmp(m, "nop") == 0) { return RETK_OP_NOP; }
    /* AArch64 aliases used by Capstone. */
    if (strcmp(m, "ldr") == 0 || strcmp(m, "ldp") == 0 ||
        strcmp(m, "str") == 0 || strcmp(m, "stp") == 0 ||
        strcmp(m, "movz") == 0 || strcmp(m, "movn") == 0 ||
        strcmp(m, "movk") == 0) {
        return RETK_OP_MOV;
    }
    if (strcmp(m, "lsl") == 0) { return RETK_OP_SHL; }
    if (strcmp(m, "lsr") == 0 || strcmp(m, "asr") == 0) {
        return RETK_OP_SHR;
    }
    if (strcmp(m, "bl") == 0 || strcmp(m, "blr") == 0) {
        return RETK_OP_CALL;
    }
    if (strcmp(m, "b") == 0 || strcmp(m, "br") == 0) {
        return RETK_OP_JMP;
    }
    if (strcmp(m, "cbz") == 0 || strcmp(m, "cbnz") == 0 ||
        strcmp(m, "tbz") == 0 || strcmp(m, "tbnz") == 0 ||
        (m[0] == 'b' && m[1] == '.')) {
        return RETK_OP_JCC;
    }
    /* Every other mnemonic beginning with 'j' is a conditional branch. */
    if (m[0] == 'j') {
        return RETK_OP_JCC;
    }
    return RETK_OP_OTHER;
}

static int operand_is_write(const retk_arch_descriptor_t *arch,
                            const cs_insn *insn, uint8_t index,
                            retk_opcode_t opcode)
{
    (void)arch;  /* used only when Capstone exposes access metadata */
    (void)insn;  /* used only when Capstone exposes access metadata */
#if defined(CS_API_MAJOR) && CS_API_MAJOR >= 4
    if (strcmp(arch->name, "aarch64") == 0) {
        const cs_arm64_op *op = &insn->detail->arm64.operands[index];

        if ((op->access & CS_AC_WRITE) != 0) {
            return 1;
        }
        if ((op->access & CS_AC_READ) != 0) {
            return 0;
        }
    } else if (strcmp(arch->name, "arm") == 0 ||
               strcmp(arch->name, "thumb") == 0) {
        const cs_arm_op *op = &insn->detail->arm.operands[index];

        if ((op->access & CS_AC_WRITE) != 0) {
            return 1;
        }
        if ((op->access & CS_AC_READ) != 0) {
            return 0;
        }
    } else {
        const cs_x86_op *op = &insn->detail->x86.operands[index];

        if ((op->access & CS_AC_WRITE) != 0) {
            return 1;
        }
        if ((op->access & CS_AC_READ) != 0) {
            return 0;
        }
    }
#endif
    /* No access metadata: only an arithmetic destination is a write. Push,
       pop, compare, test and branches never write through operand zero. */
    if (index != 0u) {
        return 0;
    }
    switch (opcode) {
    case RETK_OP_PUSH:
    case RETK_OP_POP:
    case RETK_OP_CMP:
    case RETK_OP_TEST:
    case RETK_OP_JMP:
    case RETK_OP_JCC:
    case RETK_OP_CALL:
    case RETK_OP_RET:
    case RETK_OP_NOP:
        return 0;
    default:
        return 1;
    }
}

retk_status_t retk_ir_lower(const retk_arch_descriptor_t *arch, csh handle,
                            const cs_insn *insn, retk_insn_t *out)
{
    uint32_t flags = 0;
    uint8_t count = 0;
    uint8_t i;
    int truncated = 0;
    retk_status_t status;

    if (arch == NULL || insn == NULL || out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (insn->size == 0u || insn->size > sizeof(out->raw)) {
        return RETK_E_FORMAT;
    }

    out->address = insn->address;
    out->size = (uint32_t)insn->size;
    memcpy(out->raw, insn->bytes, insn->size);
    out->opcode = opcode_for(insn->mnemonic);

    if (cs_insn_group(handle, insn, CS_GRP_JUMP) ||
        cs_insn_group(handle, insn, CS_GRP_CALL) ||
        cs_insn_group(handle, insn, CS_GRP_RET) ||
        cs_insn_group(handle, insn, CS_GRP_INT) ||
        cs_insn_group(handle, insn, CS_GRP_IRET)) {
        flags |= RETK_INSN_FLAG_CONTROL_FLOW;
    }
    if (cs_insn_group(handle, insn, CS_GRP_PRIVILEGE)) {
        flags |= RETK_INSN_FLAG_PRIVILEGED;
    }
    if (out->opcode == RETK_OP_JCC) {
        flags |= RETK_INSN_FLAG_CONDITIONAL;
    }

    status = retk_ir_operand_count(arch, insn, &count, &truncated);
    if (status != RETK_OK) {
        return status;
    }
    if (truncated) {
        flags |= RETK_INSN_FLAG_OPERANDS_TRUNCATED;
    }
    out->operand_count = count;
    for (i = 0; i < count; ++i) {
        status = retk_ir_lower_operand(arch, handle, insn, i,
                                       &out->operands[i]);
        if (status != RETK_OK) {
            memset(out, 0, sizeof(*out));
            return status;
        }
        if (out->operands[i].kind == RETK_OPERAND_MEM) {
            flags |= RETK_INSN_FLAG_MEM_READ;
            if (operand_is_write(arch, insn, i, out->opcode)) {
                flags |= RETK_INSN_FLAG_MEM_WRITE;
            }
        }
    }
    out->flags = flags;
    return RETK_OK;
}
