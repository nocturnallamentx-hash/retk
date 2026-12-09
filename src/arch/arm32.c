#include "internal/arch_internal.h"

static const retk_register_t arm_registers[] = {
    {"r0", RETK_REG_ARM_R0, 4, RETK_REG_CLASS_GPR},
    {"r1", RETK_REG_ARM_R1, 4, RETK_REG_CLASS_GPR},
    {"r2", RETK_REG_ARM_R2, 4, RETK_REG_CLASS_GPR},
    {"r3", RETK_REG_ARM_R3, 4, RETK_REG_CLASS_GPR},
    {"r4", RETK_REG_ARM_R4, 4, RETK_REG_CLASS_GPR},
    {"r5", RETK_REG_ARM_R5, 4, RETK_REG_CLASS_GPR},
    {"r6", RETK_REG_ARM_R6, 4, RETK_REG_CLASS_GPR},
    {"r7", RETK_REG_ARM_R7, 4, RETK_REG_CLASS_GPR},
    {"r8", RETK_REG_ARM_R8, 4, RETK_REG_CLASS_GPR},
    {"r9", RETK_REG_ARM_R9, 4, RETK_REG_CLASS_GPR},
    {"r10", RETK_REG_ARM_R10, 4, RETK_REG_CLASS_GPR},
    {"r11", RETK_REG_ARM_R11, 4, RETK_REG_CLASS_GPR},
    {"r12", RETK_REG_ARM_R12, 4, RETK_REG_CLASS_GPR},
    {"sp", RETK_REG_ARM_SP, 4, RETK_REG_CLASS_GPR},
    {"r13", RETK_REG_ARM_SP, 4, RETK_REG_CLASS_GPR},
    {"lr", RETK_REG_ARM_LR, 4, RETK_REG_CLASS_GPR},
    {"r14", RETK_REG_ARM_LR, 4, RETK_REG_CLASS_GPR},
    {"pc", RETK_REG_ARM_PC, 4, RETK_REG_CLASS_IP},
    {"r15", RETK_REG_ARM_PC, 4, RETK_REG_CLASS_IP},
    {"cpsr", RETK_REG_ARM_CPSR, 4, RETK_REG_CLASS_FLAGS}
};

static const retk_calling_conv_t aapcs32_cc = {
    "aapcs32",
    4, { RETK_REG_ARM_R0, RETK_REG_ARM_R1, RETK_REG_ARM_R2, RETK_REG_ARM_R3 },
    0, { 0 },
    RETK_REG_ARM_R0, RETK_REG_INVALID,
    RETK_REG_ARM_SP, RETK_REG_ARM_R11
};

const retk_arch_descriptor_t retk_arch_arm = {
    "arm", 32, 1, "pc", "sp", "r11",
    arm_registers, sizeof(arm_registers) / sizeof(arm_registers[0]),
    &aapcs32_cc, "arm", "arm"
};

const retk_arch_descriptor_t retk_arch_thumb = {
    "thumb", 32, 1, "pc", "sp", "r11",
    arm_registers, sizeof(arm_registers) / sizeof(arm_registers[0]),
    &aapcs32_cc, "arm", "thumb"
};
