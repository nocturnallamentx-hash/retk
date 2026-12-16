/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Fuzz target for the disassembly pipeline: Capstone decode into RETK's own
 * IR, then the formatter that renders mnemonic and operand text.
 *
 * Every input is decoded as every supported architecture in both byte
 * orders. That is the interesting matrix: the same bytes mean different
 * instructions to x86, ARM and Thumb, and the IR lowering plus the operand
 * formatter is where RETK's own code runs rather than Capstone's. The
 * decoder is capped at 64 instructions per combination so one input costs
 * 5 arches x 2 orders x 64 instructions, whatever its length.
 *
 * Without a registered backend (a build with Capstone disabled) the calls
 * return RETK_E_UNSUPPORTED; the target still compiles and the seed test
 * still verifies that error path.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz_driver.h"

#include "retk/disasm.h"
#include "retk/retk.h"
#include "retk/status.h"

#define RETK_FUZZ_MAX_INPUT (4u * 1024u)
#define RETK_FUZZ_MAX_INSNS 64u

static retk_context_t *fuzz_ctx;

/* Released at exit so a leak checker sees no outstanding allocation: the
 * context is the one object a fuzz process is allowed to keep. */
static void fuzz_shutdown(void)
{
    retk_shutdown(fuzz_ctx);
    fuzz_ctx = NULL;
}

static const retk_arch_t fuzz_arches[] = {
    RETK_ARCH_X86,
    RETK_ARCH_X86_64,
    RETK_ARCH_ARM64,
    RETK_ARCH_ARM,
    RETK_ARCH_THUMB
};

static const retk_endian_t fuzz_endians[] = {
    RETK_ENDIAN_LITTLE,
    RETK_ENDIAN_BIG
};

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (retk_initialize(NULL, &fuzz_ctx) != RETK_OK) {
        return -1;
    }
    (void)atexit(fuzz_shutdown);
    return 0;
}

static void fuzz_decode(retk_arch_t arch, retk_endian_t endian,
                        const uint8_t *data, size_t size)
{
    retk_insn_t *insns = NULL;
    retk_disasm_text_t *texts = NULL;
    size_t count = 0;

    if (retk_disasm_bytes_endian(fuzz_ctx, arch, endian, data, size, 0x1000u,
                                 RETK_FUZZ_MAX_INSNS, &insns,
                                 &count) != RETK_OK) {
        return;
    }
    if (insns == NULL) {
        return;
    }
    (void)retk_disasm_format_arch(fuzz_ctx, arch, insns, count, &texts);
    if (texts != NULL) {
        retk_disasm_format_free(texts);
    }
    retk_disasm_free(insns, count);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t arch_index;
    size_t endian_index;

    if (fuzz_ctx == NULL || size == 0u || size > RETK_FUZZ_MAX_INPUT) {
        return 0;
    }

    for (arch_index = 0u;
         arch_index < sizeof(fuzz_arches) / sizeof(fuzz_arches[0]);
         ++arch_index) {
        for (endian_index = 0u;
             endian_index < sizeof(fuzz_endians) / sizeof(fuzz_endians[0]);
             ++endian_index) {
            fuzz_decode(fuzz_arches[arch_index], fuzz_endians[endian_index],
                        data, size);
        }
    }

    /* The non-endian entry point resolves the native order itself. */
    {
        retk_insn_t *insns = NULL;
        size_t count = 0;

        if (retk_disasm_bytes(fuzz_ctx, RETK_ARCH_X86_64, data, size, 0x1000u,
                              RETK_FUZZ_MAX_INSNS, &insns,
                              &count) == RETK_OK) {
            retk_disasm_free(insns, count);
        }
    }
    return 0;
}
