/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_DISASM_H
#define RETK_DISASM_H

#include <stddef.h>
#include <stdint.h>

#include "retk/binary.h"
#include "retk/status.h"
#include "retk/types.h"

#define RETK_DISASM_MAX_INSNS (1u << 20)
#define RETK_DISASM_MAX_BUFFER_BYTES (16u * 1024u * 1024u)
#define RETK_DISASM_MAX_BUFFER_INSNS (1u << 16)

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    RETK_OP_INVALID = 0,
    RETK_OP_MOV,
    RETK_OP_ADD,
    RETK_OP_SUB,
    RETK_OP_MUL,
    RETK_OP_DIV,
    RETK_OP_AND,
    RETK_OP_OR,
    RETK_OP_XOR,
    RETK_OP_SHL,
    RETK_OP_SHR,
    RETK_OP_CMP,
    RETK_OP_TEST,
    RETK_OP_LEA,
    RETK_OP_PUSH,
    RETK_OP_POP,
    RETK_OP_JMP,
    RETK_OP_JCC,
    RETK_OP_CALL,
    RETK_OP_RET,
    RETK_OP_NOP,
    RETK_OP_OTHER
} retk_opcode_t;

typedef enum {
    RETK_OPERAND_NONE = 0,
    RETK_OPERAND_REG,
    RETK_OPERAND_IMM,
    RETK_OPERAND_MEM
} retk_operand_kind_t;

typedef struct {
    retk_operand_kind_t kind;
    uint8_t             size; /* width in bytes */
    uint16_t            reg_id;
    int64_t             imm;
    uint16_t            base_reg;
    uint16_t            index_reg;
    uint8_t             scale;
    int64_t             disp;
} retk_operand_t;

/*
 * One decoded instruction in RETK's own IR. Backends translate their native
 * instruction struct into this; no third-party type crosses the API.
 */
typedef struct {
    uint64_t       address;
    uint8_t        raw[16];
    uint32_t       size;
    retk_opcode_t  opcode;
    uint32_t       flags;
    uint8_t        operand_count;
    retk_operand_t operands[4];
} retk_insn_t;

#define RETK_DISASM_MNEMONIC_SIZE 32u
#define RETK_DISASM_OPERAND_TEXT_SIZE 160u

typedef struct {
    char mnemonic[RETK_DISASM_MNEMONIC_SIZE];
    char operand_text[RETK_DISASM_OPERAND_TEXT_SIZE];
} retk_disasm_text_t;

/* True when a disassembly backend is registered in this process. */
int retk_disasm_available(void);

/*
 * Decodes up to `count` instructions starting at virtual address `va`.
 * `*out` is a malloc'd array owned by the caller and released with
 * retk_disasm_free(). On failure `*out` is NULL and `*out_count` is 0.
 */
retk_status_t retk_disasm_range(retk_context_t *ctx, retk_binary_t *binary,
                                uint64_t va, size_t count,
                                retk_insn_t **out, size_t *out_count);
retk_status_t retk_disasm_bytes(retk_context_t *ctx, retk_arch_t arch,
                                const uint8_t *bytes, size_t byte_count,
                                uint64_t va, size_t max_count,
                                retk_insn_t **out, size_t *out_count);
retk_status_t retk_disasm_bytes_endian(
    retk_context_t *ctx, retk_arch_t arch, retk_endian_t endian,
    const uint8_t *bytes, size_t byte_count, uint64_t va, size_t max_count,
    retk_insn_t **out, size_t *out_count);
void          retk_disasm_free(retk_insn_t *insns, size_t count);
retk_status_t retk_disasm_format(retk_context_t *ctx, retk_binary_t *binary,
                                 const retk_insn_t *insns, size_t count,
                                 retk_disasm_text_t **out);
retk_status_t retk_disasm_format_arch(retk_context_t *ctx, retk_arch_t arch,
                                      const retk_insn_t *insns, size_t count,
                                      retk_disasm_text_t **out);
void          retk_disasm_format_free(retk_disasm_text_t *texts);

#ifdef __cplusplus
}
#endif

#endif /* RETK_DISASM_H */
