#include "internal/capstone_bridge_internal.h"

#include <stdlib.h>
#include <string.h>

struct retk_decoder {
    csh handle;
    const retk_arch_descriptor_t *arch;
};

static int resolve_cs_target(const retk_arch_descriptor_t *arch,
                             int *cs_arch_out, int *cs_mode_out)
{
    const char *a = retk_arch_capstone_arch(arch);
    const char *m = retk_arch_capstone_mode(arch);
    int endian_mode;

    if (a == NULL || m == NULL || arch == NULL) {
        return 0;
    }
    endian_mode = arch->little_endian ? CS_MODE_LITTLE_ENDIAN
                                      : CS_MODE_BIG_ENDIAN;
    if (strcmp(a, "arm64") == 0) {
        if (arch->word_bits != 64u || strcmp(m, "64") != 0) {
            return 0;
        }
        *cs_arch_out = CS_ARCH_ARM64;
        *cs_mode_out = endian_mode;
        return 1;
    }
    if (strcmp(a, "arm") == 0 && arch->word_bits == 32u) {
        *cs_arch_out = CS_ARCH_ARM;
        *cs_mode_out = (strcmp(m, "thumb") == 0 ? CS_MODE_THUMB : CS_MODE_ARM) |
                       endian_mode;
        return 1;
    }
    if (strcmp(a, "x86") != 0 || !arch->little_endian) {
        return 0;
    }
    if (strcmp(m, "64") == 0 && arch->word_bits == 64) {
        *cs_arch_out = CS_ARCH_X86;
        *cs_mode_out = CS_MODE_64;
        return 1;
    }
    if (strcmp(m, "32") == 0 && arch->word_bits == 32) {
        *cs_arch_out = CS_ARCH_X86;
        *cs_mode_out = CS_MODE_32;
        return 1;
    }
    return 0;
}

retk_status_t retk_decoder_create(const retk_arch_descriptor_t *arch,
                                  retk_decoder_t **out)
{
    retk_decoder_t *decoder;
    int cs_arch_id;
    int cs_mode_id;

    if (arch == NULL || out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (!resolve_cs_target(arch, &cs_arch_id, &cs_mode_id)) {
        return RETK_E_ARCH;
    }

    decoder = (retk_decoder_t *)malloc(sizeof(*decoder));
    if (decoder == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    decoder->arch = arch;
    decoder->handle = 0;

    if (cs_open((cs_arch)cs_arch_id, (cs_mode)cs_mode_id, &decoder->handle)
        != CS_ERR_OK) {
        free(decoder);
        return RETK_E_ARCH;
    }
    if (cs_option(decoder->handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
        cs_close(&decoder->handle);
        free(decoder);
        return RETK_E_INTERNAL;
    }
    *out = decoder;
    return RETK_OK;
}

void retk_decoder_destroy(retk_decoder_t *decoder)
{
    if (decoder == NULL) {
        return;
    }
    cs_close(&decoder->handle);
    free(decoder);
}

retk_status_t retk_decoder_decode_one(retk_decoder_t *decoder,
                                      const uint8_t *code, size_t len,
                                      uint64_t va, retk_insn_t *out,
                                      uint64_t *out_error_va)
{
    cs_insn *insn;
    const uint8_t *cursor;
    size_t remaining;
    uint64_t address;
    retk_status_t status;

    if (decoder == NULL || code == NULL || out == NULL || len == 0) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));

    insn = cs_malloc(decoder->handle);
    if (insn == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }

    cursor = code;
    remaining = len;
    address = va;
    if (!cs_disasm_iter(decoder->handle, &cursor, &remaining, &address, insn)) {
        cs_free(insn, 1);
        if (out_error_va != NULL) {
            *out_error_va = va;
        }
        return RETK_E_FORMAT;
    }

    status = retk_ir_lower(decoder->arch, decoder->handle, insn, out);
    cs_free(insn, 1);
    if (status != RETK_OK && out_error_va != NULL) {
        *out_error_va = va;
    }
    return status;
}
