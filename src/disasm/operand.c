#include "internal/capstone_bridge_internal.h"

#include <string.h>

/* X86_REG_INVALID and ARM64_REG_INVALID are both zero, so a plain register
   number is enough at this boundary and no Capstone enum leaks upward. */
static uint16_t reg_id_from_cs(const retk_arch_descriptor_t *arch, csh handle,
                               unsigned int reg)
{
    const char *name;
    const retk_register_t *entry;

    if (reg == 0u) {
        return RETK_REG_INVALID;
    }
    name = cs_reg_name(handle, reg);
    if (name == NULL) {
        return RETK_REG_INVALID;
    }
    entry = retk_arch_reg_by_name(arch, name);
    return entry == NULL ? RETK_REG_INVALID : entry->id;
}

static int is_arm64_arch(const retk_arch_descriptor_t *arch)
{
    return strcmp(arch->name, "aarch64") == 0;
}

static int is_arm32_arch(const retk_arch_descriptor_t *arch)
{
    return strcmp(arch->name, "arm") == 0 ||
           strcmp(arch->name, "thumb") == 0;
}

retk_status_t retk_ir_operand_count(const retk_arch_descriptor_t *arch,
                                    const cs_insn *insn, uint8_t *out,
                                    int *out_truncated)
{
    uint8_t count;

    if (out_truncated != NULL) {
        *out_truncated = 0;
    }
    if (arch == NULL || arch->name == NULL || insn == NULL || out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (insn->detail == NULL) {
        return RETK_E_STATE;
    }
    if (strcmp(arch->name, "x86") != 0 &&
        strcmp(arch->name, "x86_64") != 0 &&
        !is_arm64_arch(arch) && !is_arm32_arch(arch)) {
        return RETK_E_UNSUPPORTED;
    }

    count = is_arm64_arch(arch) ? insn->detail->arm64.op_count :
            is_arm32_arch(arch) ? insn->detail->arm.op_count :
                                  insn->detail->x86.op_count;
    /* The frozen IR has four operand slots; extra operands are cut but the
       caller is told so the IR is not mistaken for a complete decode. */
    if (count > 4u) {
        count = 4u;
        if (out_truncated != NULL) {
            *out_truncated = 1;
        }
    }
    *out = count;
    return RETK_OK;
}

static retk_status_t lower_x86_operand(const retk_arch_descriptor_t *arch,
                                       csh handle, const cs_insn *insn,
                                       uint8_t index, retk_operand_t *out)
{
    const cs_x86_op *op = &insn->detail->x86.operands[index];

    out->size = op->size;
    switch (op->type) {
    case X86_OP_REG:
        out->kind = RETK_OPERAND_REG;
        out->reg_id = reg_id_from_cs(arch, handle, (unsigned int)op->reg);
        break;
    case X86_OP_IMM:
        out->kind = RETK_OPERAND_IMM;
        out->imm = op->imm;
        break;
    case X86_OP_MEM:
        out->kind = RETK_OPERAND_MEM;
        out->base_reg = reg_id_from_cs(arch, handle, (unsigned int)op->mem.base);
        out->index_reg = reg_id_from_cs(arch, handle,
                                        (unsigned int)op->mem.index);
        out->scale = (uint8_t)op->mem.scale;
        out->disp = op->mem.disp;
        break;
    default:
        return RETK_E_UNSUPPORTED;
    }
    return RETK_OK;
}

static retk_status_t lower_arm64_operand(const retk_arch_descriptor_t *arch,
                                         csh handle, const cs_insn *insn,
                                         uint8_t index, retk_operand_t *out)
{
    const cs_arm64_op *op = &insn->detail->arm64.operands[index];
    const retk_register_t *reg;

    switch (op->type) {
    case ARM64_OP_REG:
        out->kind = RETK_OPERAND_REG;
        out->reg_id = reg_id_from_cs(arch, handle, (unsigned int)op->reg);
        reg = retk_arch_reg_by_id(arch, out->reg_id);
        out->size = reg == NULL ? 8u : reg->size;
        break;
    case ARM64_OP_IMM:
        out->kind = RETK_OPERAND_IMM;
        out->imm = op->imm;
        out->size = 8u;
        break;
    case ARM64_OP_MEM:
        out->kind = RETK_OPERAND_MEM;
        out->base_reg = reg_id_from_cs(arch, handle,
                                       (unsigned int)op->mem.base);
        out->index_reg = reg_id_from_cs(arch, handle,
                                        (unsigned int)op->mem.index);
        out->scale = 1u;
        out->disp = (int64_t)op->mem.disp;
        out->size = 8u;
        break;
    default:
        return RETK_E_UNSUPPORTED;
    }
    return RETK_OK;
}

static retk_status_t lower_arm32_operand(const retk_arch_descriptor_t *arch,
                                         csh handle, const cs_insn *insn,
                                         uint8_t index, retk_operand_t *out)
{
    const cs_arm_op *op = &insn->detail->arm.operands[index];
    const retk_register_t *reg;

    switch (op->type) {
    case ARM_OP_REG:
        out->kind = RETK_OPERAND_REG;
        out->reg_id = reg_id_from_cs(arch, handle, (unsigned int)op->reg);
        reg = retk_arch_reg_by_id(arch, out->reg_id);
        out->size = reg == NULL ? 4u : reg->size;
        break;
    case ARM_OP_IMM:
        out->kind = RETK_OPERAND_IMM;
        out->imm = op->imm;
        out->size = 4u;
        break;
    case ARM_OP_MEM:
        out->kind = RETK_OPERAND_MEM;
        out->base_reg = reg_id_from_cs(arch, handle,
                                       (unsigned int)op->mem.base);
        out->index_reg = reg_id_from_cs(arch, handle,
                                        (unsigned int)op->mem.index);
        out->scale = (uint8_t)(op->mem.scale < 0 ? 0 : op->mem.scale);
        out->disp = op->mem.disp;
        out->size = 4u;
        break;
    default:
        return RETK_E_UNSUPPORTED;
    }
    return RETK_OK;
}

retk_status_t retk_ir_lower_operand(const retk_arch_descriptor_t *arch,
                                    csh handle, const cs_insn *insn,
                                    uint8_t index, retk_operand_t *out)
{
    uint8_t count;

    if (arch == NULL || insn == NULL || out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (insn->detail == NULL) {
        return RETK_E_STATE;
    }

    count = is_arm64_arch(arch) ? insn->detail->arm64.op_count :
            is_arm32_arch(arch) ? insn->detail->arm.op_count :
                                  insn->detail->x86.op_count;
    if (index >= count) {
        return RETK_E_INVALID_ARGUMENT;
    }

    memset(out, 0, sizeof(*out));
    if (is_arm64_arch(arch)) {
        return lower_arm64_operand(arch, handle, insn, index, out);
    }
    if (is_arm32_arch(arch)) {
        return lower_arm32_operand(arch, handle, insn, index, out);
    }
    return lower_x86_operand(arch, handle, insn, index, out);
}
