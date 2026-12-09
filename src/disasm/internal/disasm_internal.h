#ifndef RETK_DISASM_INTERNAL_H
#define RETK_DISASM_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include <retk/retk.h>

#include "../../arch/internal/arch_internal.h"

/* Lane-B internal IR flags. They live in retk_insn_t.flags, whose upper bits
   are reserved by the frozen contract. */
#define RETK_INSN_FLAG_INVALID            (1u << 0)
#define RETK_INSN_FLAG_CONTROL_FLOW       (1u << 1)
#define RETK_INSN_FLAG_CONDITIONAL        (1u << 2)
#define RETK_INSN_FLAG_MEM_READ           (1u << 3)
#define RETK_INSN_FLAG_MEM_WRITE          (1u << 4)
#define RETK_INSN_FLAG_PRIVILEGED         (1u << 5)
#define RETK_INSN_FLAG_OPERANDS_TRUNCATED (1u << 6)

#define RETK_DISASM_FLAG_NONE         0u
#define RETK_DISASM_FLAG_SKIP_INVALID (1u << 0)

typedef struct retk_decoder retk_decoder_t;

retk_status_t retk_decoder_create(const retk_arch_descriptor_t *arch,
                                  retk_decoder_t **out);
void retk_decoder_destroy(retk_decoder_t *decoder);
retk_status_t retk_decoder_decode_one(retk_decoder_t *decoder,
                                      const uint8_t *code, size_t len,
                                      uint64_t va, retk_insn_t *out,
                                      uint64_t *out_error_va);

retk_status_t retk_disasm_buffer(const retk_arch_descriptor_t *arch,
                                 const uint8_t *code, size_t len,
                                 uint64_t base_va, uint32_t flags,
                                 retk_insn_t **out, size_t *out_count,
                                 uint64_t *out_error_va);
retk_status_t retk_disasm_buffer_limited(
    const retk_arch_descriptor_t *arch, const uint8_t *code, size_t len,
    uint64_t base_va, size_t max_count, uint32_t flags, retk_insn_t **out,
    size_t *out_count, uint64_t *out_error_va);

#endif /* RETK_DISASM_INTERNAL_H */
