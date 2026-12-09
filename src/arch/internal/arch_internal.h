#ifndef RETK_ARCH_INTERNAL_H
#define RETK_ARCH_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include <retk/retk.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Internal ids are deliberately distinct from the public retk_arch_t
   enumerators; conversion happens once at the backend edge. */
typedef enum {
    RETK_ARCH_ID_X86 = 0,
    RETK_ARCH_ID_X86_64 = 1,
    RETK_ARCH_ID_AARCH64 = 2,
    RETK_ARCH_ID_ARM = 3,
    RETK_ARCH_ID_THUMB = 4,
    RETK_ARCH_ID_COUNT = 5
} retk_arch_id_t;

/* Register ids are shared by the x86 and x86-64 descriptors so the IR stays
   stable when the loader reports either word size for the same register file. */
typedef enum {
    RETK_REG_INVALID = 0,
    RETK_REG_X86_RAX = 1,
    RETK_REG_X86_RCX = 2,
    RETK_REG_X86_RDX = 3,
    RETK_REG_X86_RBX = 4,
    RETK_REG_X86_RSP = 5,
    RETK_REG_X86_RBP = 6,
    RETK_REG_X86_RSI = 7,
    RETK_REG_X86_RDI = 8,
    RETK_REG_X86_R8 = 9,
    RETK_REG_X86_R9 = 10,
    RETK_REG_X86_R10 = 11,
    RETK_REG_X86_R11 = 12,
    RETK_REG_X86_R12 = 13,
    RETK_REG_X86_R13 = 14,
    RETK_REG_X86_R14 = 15,
    RETK_REG_X86_R15 = 16,
    RETK_REG_X86_RIP = 17,
    RETK_REG_X86_RFLAGS = 18,
    RETK_REG_X86_XMM0 = 19,
    RETK_REG_X86_XMM1 = 20,
    RETK_REG_X86_XMM2 = 21,
    RETK_REG_X86_XMM3 = 22,
    RETK_REG_X86_XMM4 = 23,
    RETK_REG_X86_XMM5 = 24,
    RETK_REG_X86_XMM6 = 25,
    RETK_REG_X86_XMM7 = 26,
    RETK_REG_X86_XMM8 = 27,
    RETK_REG_X86_XMM9 = 28,
    RETK_REG_X86_XMM10 = 29,
    RETK_REG_X86_XMM11 = 30,
    RETK_REG_X86_XMM12 = 31,
    RETK_REG_X86_XMM13 = 32,
    RETK_REG_X86_XMM14 = 33,
    RETK_REG_X86_XMM15 = 34,
    RETK_REG_X86_CS = 35,
    RETK_REG_X86_DS = 36,
    RETK_REG_X86_ES = 37,
    RETK_REG_X86_FS = 38,
    RETK_REG_X86_GS = 39,
    RETK_REG_X86_SS = 40,
    RETK_REG_X86_ST0 = 41,
    RETK_REG_X86_ST1 = 42,
    RETK_REG_X86_ST2 = 43,
    RETK_REG_X86_ST3 = 44,
    RETK_REG_X86_ST4 = 45,
    RETK_REG_X86_ST5 = 46,
    RETK_REG_X86_ST6 = 47,
    RETK_REG_X86_ST7 = 48
} retk_x86_reg_id_t;

/* AArch64 ids live in a disjoint range: the IR must never confuse a register
   family from a different ISA after a loader reports the wrong arch. */
typedef enum {
    RETK_REG_ARM64_X0 = 0x0100,
    RETK_REG_ARM64_X1,
    RETK_REG_ARM64_X2,
    RETK_REG_ARM64_X3,
    RETK_REG_ARM64_X4,
    RETK_REG_ARM64_X5,
    RETK_REG_ARM64_X6,
    RETK_REG_ARM64_X7,
    RETK_REG_ARM64_X8,
    RETK_REG_ARM64_X9,
    RETK_REG_ARM64_X10,
    RETK_REG_ARM64_X11,
    RETK_REG_ARM64_X12,
    RETK_REG_ARM64_X13,
    RETK_REG_ARM64_X14,
    RETK_REG_ARM64_X15,
    RETK_REG_ARM64_X16,
    RETK_REG_ARM64_X17,
    RETK_REG_ARM64_X18,
    RETK_REG_ARM64_X19,
    RETK_REG_ARM64_X20,
    RETK_REG_ARM64_X21,
    RETK_REG_ARM64_X22,
    RETK_REG_ARM64_X23,
    RETK_REG_ARM64_X24,
    RETK_REG_ARM64_X25,
    RETK_REG_ARM64_X26,
    RETK_REG_ARM64_X27,
    RETK_REG_ARM64_X28,
    RETK_REG_ARM64_X29,
    RETK_REG_ARM64_X30,
    RETK_REG_ARM64_SP = 0x0120,
    RETK_REG_ARM64_ZR = 0x0121,
    RETK_REG_ARM64_PC = 0x0122,
    RETK_REG_ARM64_V0 = 0x0140,
    RETK_REG_ARM64_V1,
    RETK_REG_ARM64_V2,
    RETK_REG_ARM64_V3,
    RETK_REG_ARM64_V4,
    RETK_REG_ARM64_V5,
    RETK_REG_ARM64_V6,
    RETK_REG_ARM64_V7
} retk_arm64_reg_id_t;

typedef enum {
    RETK_REG_ARM_R0 = 0x0200,
    RETK_REG_ARM_R1,
    RETK_REG_ARM_R2,
    RETK_REG_ARM_R3,
    RETK_REG_ARM_R4,
    RETK_REG_ARM_R5,
    RETK_REG_ARM_R6,
    RETK_REG_ARM_R7,
    RETK_REG_ARM_R8,
    RETK_REG_ARM_R9,
    RETK_REG_ARM_R10,
    RETK_REG_ARM_R11,
    RETK_REG_ARM_R12,
    RETK_REG_ARM_SP,
    RETK_REG_ARM_LR,
    RETK_REG_ARM_PC,
    RETK_REG_ARM_CPSR
} retk_arm_reg_id_t;

typedef enum {
    RETK_REG_CLASS_GPR = 0,
    RETK_REG_CLASS_VEC,
    RETK_REG_CLASS_FLAGS,
    RETK_REG_CLASS_SEG,
    RETK_REG_CLASS_IP,
    RETK_REG_CLASS_OTHER
} retk_register_class_t;

typedef struct {
    const char *name;
    uint16_t id;
    uint8_t size;
    retk_register_class_t class;
} retk_register_t;

typedef struct {
    const char *name;
    uint8_t gp_arg_count;
    uint16_t gp_args[8];
    uint8_t fp_arg_count;
    uint16_t fp_args[8];
    uint16_t return_gp;
    uint16_t return_fp;
    uint16_t stack_pointer;
    uint16_t frame_pointer;
} retk_calling_conv_t;

typedef struct {
    const char *name;
    uint32_t word_bits;
    int little_endian;
    const char *ip_name;
    const char *sp_name;
    const char *bp_name;
    const retk_register_t *regs;
    size_t reg_count;
    const retk_calling_conv_t *cc;
    /* Capstone target names, resolved to the CS_ARCH and CS_MODE constants
       only inside the backend. No Capstone header is exposed here. */
    const char *capstone_arch;
    const char *capstone_mode;
} retk_arch_descriptor_t;

/* Fixed count keeps the descriptor a compile-time constant in C. */
#define RETK_X86_REG_COUNT 102u

extern const retk_register_t retk_x86_registers[RETK_X86_REG_COUNT];
extern const size_t retk_x86_register_count;
extern const retk_arch_descriptor_t retk_arch_x86;
extern const retk_arch_descriptor_t retk_arch_x86_64;
extern const retk_arch_descriptor_t retk_arch_arm64;
extern const retk_arch_descriptor_t retk_arch_arm;
extern const retk_arch_descriptor_t retk_arch_thumb;

/* SLEIGH language id consumed by the decompiler sidecar (ADR-0015 §4.4).
   No .sla or .slaspec is ever read in this process. */
const char *retk_arch_sleigh_language(retk_arch_id_t id);
retk_status_t retk_arch_sleigh_language_for(const retk_arch_descriptor_t *arch,
                                            const char **out);

/* Public retk_arch_t -> internal id. RETK_ARCH_UNKNOWN is RETK_E_ARCH. */
retk_status_t retk_arch_id_from_public(retk_arch_t arch, retk_arch_id_t *out);

const retk_arch_descriptor_t *retk_arch_get(retk_arch_id_t id);
const retk_arch_descriptor_t *retk_arch_lookup(const char *name);
const retk_register_t *retk_arch_reg_by_name(const retk_arch_descriptor_t *arch,
                                             const char *name);
const retk_register_t *retk_arch_reg_by_id(const retk_arch_descriptor_t *arch,
                                           uint16_t id);
const char *retk_arch_capstone_arch(const retk_arch_descriptor_t *arch);
const char *retk_arch_capstone_mode(const retk_arch_descriptor_t *arch);

#ifdef __cplusplus
}
#endif

#endif /* RETK_ARCH_INTERNAL_H */
