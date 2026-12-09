#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "arch/internal/arch_internal.h"
#include "core/internal.h"
#include "disasm/internal/disasm_internal.h"
#include "loader/internal.h"
#include "retk/disasm.h"

#ifdef RETK_HAVE_CAPSTONE
#include <capstone/capstone.h>
#endif

#ifdef RETK_HAVE_CAPSTONE
static retk_status_t format_arch(retk_arch_t public_arch,
                                 uint8_t little_endian, csh *handle)
{
    retk_arch_id_t arch_id;
    const retk_arch_descriptor_t *arch;
    cs_arch cs_arch_id;
    cs_mode cs_mode_id;
    retk_status_t status;

    status = retk_arch_id_from_public(public_arch, &arch_id);
    if (status != RETK_OK) {
        return status;
    }
    arch = retk_arch_get(arch_id);
    if (arch == NULL) {
        retk_error_set(RETK_E_ARCH,
                       "text formatting requires a supported architecture");
        return RETK_E_ARCH;
    }
    if (strcmp(arch->name, "x86") == 0 && arch->word_bits == 32u) {
        if (!little_endian) {
            return RETK_E_ARCH;
        }
        cs_arch_id = CS_ARCH_X86;
        cs_mode_id = CS_MODE_32;
    } else if (strcmp(arch->name, "x86_64") == 0 && arch->word_bits == 64u) {
        if (!little_endian) {
            return RETK_E_ARCH;
        }
        cs_arch_id = CS_ARCH_X86;
        cs_mode_id = CS_MODE_64;
    } else if (strcmp(arch->name, "aarch64") == 0 && arch->word_bits == 64u) {
        cs_arch_id = CS_ARCH_ARM64;
        cs_mode_id = little_endian ? CS_MODE_LITTLE_ENDIAN
                                   : CS_MODE_BIG_ENDIAN;
    } else if (strcmp(arch->name, "arm") == 0 && arch->word_bits == 32u) {
        cs_arch_id = CS_ARCH_ARM;
        cs_mode_id = strcmp(arch->capstone_mode, "thumb") == 0
                         ? CS_MODE_THUMB : CS_MODE_ARM;
        if (!little_endian) {
            cs_mode_id |= CS_MODE_BIG_ENDIAN;
        }
    } else {
        retk_error_set(RETK_E_ARCH,
                       "text formatting is unavailable for this architecture");
        return RETK_E_ARCH;
    }
    if (cs_open(cs_arch_id, cs_mode_id, handle) != CS_ERR_OK) {
        retk_error_set(RETK_E_ARCH,
                       "Capstone could not initialize this architecture");
        return RETK_E_ARCH;
    }
    return RETK_OK;
}

static retk_status_t format_instructions(
    retk_arch_t arch, uint8_t little_endian, const retk_insn_t *insns,
    size_t count, retk_disasm_text_t **out)
{
    csh handle = 0;
    cs_insn *decoded;
    retk_disasm_text_t *texts;
    retk_status_t status;
    size_t index;

    status = format_arch(arch, little_endian, &handle);
    if (status != RETK_OK) {
        return status;
    }
    decoded = cs_malloc(handle);
    if (decoded == NULL) {
        cs_close(&handle);
        retk_error_set(RETK_E_OUT_OF_MEMORY,
                       "Capstone instruction allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }
    texts = count == 0u ? NULL
                       : (retk_disasm_text_t *)calloc(count, sizeof(*texts));
    if (count != 0u && texts == NULL) {
        cs_free(decoded, 1u);
        cs_close(&handle);
        retk_error_set(RETK_E_OUT_OF_MEMORY,
                       "disassembly text allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }
    for (index = 0u; index < count; ++index) {
        const uint8_t *cursor = insns[index].raw;
        size_t remaining = insns[index].size;
        uint64_t address = insns[index].address;

        if ((insns[index].flags & RETK_INSN_FLAG_INVALID) != 0u) {
            if (insns[index].size != 1u) {
                free(texts);
                cs_free(decoded, 1u);
                cs_close(&handle);
                retk_error_set_address(
                    RETK_E_FORMAT, insns[index].address,
                    "invalid-byte instruction has an unexpected size");
                return RETK_E_FORMAT;
            }
            memcpy(texts[index].mnemonic, "db", sizeof("db"));
            (void)snprintf(texts[index].operand_text,
                           sizeof(texts[index].operand_text), "0x%02X",
                           (unsigned)insns[index].raw[0]);
            continue;
        }
        if (remaining == 0u || remaining > sizeof(insns[index].raw) ||
            !cs_disasm_iter(handle, &cursor, &remaining, &address, decoded) ||
            decoded->size != insns[index].size) {
            free(texts);
            cs_free(decoded, 1u);
            cs_close(&handle);
            retk_error_set_address(
                RETK_E_FORMAT, insns[index].address,
                "Capstone could not format a decoded instruction");
            return RETK_E_FORMAT;
        }
        memcpy(texts[index].mnemonic, decoded->mnemonic,
               sizeof(texts[index].mnemonic));
        memcpy(texts[index].operand_text, decoded->op_str,
               sizeof(texts[index].operand_text));
    }
    cs_free(decoded, 1u);
    cs_close(&handle);
    *out = texts;
    return RETK_OK;
}
#endif

retk_status_t retk_disasm_format(retk_context_t *ctx, retk_binary_t *binary,
                                 const retk_insn_t *insns, size_t count,
                                 retk_disasm_text_t **out)
{
    retk_arch_t arch;
    retk_status_t status;

    if (ctx == NULL || binary == NULL || (count != 0u && insns == NULL) ||
        out == NULL) {
        retk_error_set(
            RETK_E_INVALID_ARGUMENT,
            "disassembly formatting requires a context, binary, instructions and output");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    status = retk_binary_arch(binary, &arch);
    if (status != RETK_OK) {
        *out = NULL;
        return status;
    }
#ifdef RETK_HAVE_CAPSTONE
    return format_instructions(arch, binary->little_endian, insns, count, out);
#else
    (void)insns;
    (void)count;
    retk_error_set(RETK_E_UNSUPPORTED, "text formatting requires Capstone");
    return RETK_E_UNSUPPORTED;
#endif
}

retk_status_t retk_disasm_format_arch(retk_context_t *ctx, retk_arch_t arch,
                                      const retk_insn_t *insns, size_t count,
                                      retk_disasm_text_t **out)
{
    if (ctx == NULL || (count != 0u && insns == NULL) || out == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "disassembly formatting requires a context, instructions and output");
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
#ifdef RETK_HAVE_CAPSTONE
    return format_instructions(arch, 1u, insns, count, out);
#else
    (void)arch;
    retk_error_set(RETK_E_UNSUPPORTED, "text formatting requires Capstone");
    return RETK_E_UNSUPPORTED;
#endif
}

void retk_disasm_format_free(retk_disasm_text_t *texts)
{
    free(texts);
}
