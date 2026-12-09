#include "internal/arch_internal.h"

static const retk_calling_conv_t sysv_amd64_cc = {
    "sysv_amd64",
    6, {
        RETK_REG_X86_RDI, RETK_REG_X86_RSI, RETK_REG_X86_RDX,
        RETK_REG_X86_RCX, RETK_REG_X86_R8, RETK_REG_X86_R9
    },
    8, {
        RETK_REG_X86_XMM0, RETK_REG_X86_XMM1, RETK_REG_X86_XMM2,
        RETK_REG_X86_XMM3, RETK_REG_X86_XMM4, RETK_REG_X86_XMM5,
        RETK_REG_X86_XMM6, RETK_REG_X86_XMM7
    },
    RETK_REG_X86_RAX, RETK_REG_X86_XMM0,
    RETK_REG_X86_RSP, RETK_REG_X86_RBP
};

const retk_arch_descriptor_t retk_arch_x86_64 = {
    "x86_64", 64, 1, "rip", "rsp", "rbp",
    retk_x86_registers, RETK_X86_REG_COUNT, &sysv_amd64_cc,
    "x86", "64"
};
