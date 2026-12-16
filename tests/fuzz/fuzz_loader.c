/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Fuzz target for the ELF/PE loader.
 *
 * Arbitrary bytes enter through retk_binary_open_memory and leave through
 * every bounded query the public API exposes: sections, symbols, imports,
 * strings, SHA-256, entry point, default code address and file-backed
 * reads. Two rules keep the run cheap and the signal high:
 *
 *   - inputs above 256 KiB are skipped; that is already four times the
 *     size needed to carry the loader's own 4096-section header table
 *   - enumeration walks at most 64 entries per list, so a hostile image
 *     claiming 262144 symbols costs the same as one claiming 64
 *
 * The va probed with retk_binary_read comes from the input itself, which
 * is what exercises the segment offset arithmetic on hostile values.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz_driver.h"

#include "retk/binary.h"
#include "retk/retk.h"
#include "retk/status.h"

#define RETK_FUZZ_MAX_INPUT (256u * 1024u)
#define RETK_FUZZ_WALK_LIMIT 64u

static retk_context_t *fuzz_ctx;

/* The context lives for the whole process, so it is released at exit:
 * without this a leak checker would flag the one allocation the fuzzer is
 * allowed to keep. */
static void fuzz_shutdown(void)
{
    retk_shutdown(fuzz_ctx);
    fuzz_ctx = NULL;
}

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

static void fuzz_walk(retk_binary_t *binary, uint64_t probe_va)
{
    retk_section_t section;
    retk_symbol_t symbol;
    retk_import_t import;
    retk_string_t string;
    retk_format_t format;
    retk_arch_t arch;
    char hex[RETK_SHA256_HEX_SIZE];
    uint8_t scratch[64];
    uint64_t value;
    size_t count;
    size_t index;
    size_t limit;
    size_t read = 0;

    count = retk_binary_section_count(binary);
    limit = count < RETK_FUZZ_WALK_LIMIT ? count : RETK_FUZZ_WALK_LIMIT;
    for (index = 0u; index < limit; ++index) {
        (void)retk_binary_section_at(binary, index, &section);
    }

    count = retk_binary_symbol_count(binary);
    limit = count < RETK_FUZZ_WALK_LIMIT ? count : RETK_FUZZ_WALK_LIMIT;
    for (index = 0u; index < limit; ++index) {
        (void)retk_binary_symbol_at(binary, index, &symbol);
    }

    count = retk_binary_import_count(binary);
    limit = count < RETK_FUZZ_WALK_LIMIT ? count : RETK_FUZZ_WALK_LIMIT;
    for (index = 0u; index < limit; ++index) {
        (void)retk_binary_import_at(binary, index, &import);
    }

    /* First access triggers the lazy string extraction over the segments. */
    (void)retk_binary_prepare_strings(binary);
    count = retk_binary_string_count(binary);
    limit = count < RETK_FUZZ_WALK_LIMIT ? count : RETK_FUZZ_WALK_LIMIT;
    for (index = 0u; index < limit; ++index) {
        (void)retk_binary_string_at(binary, index, &string);
    }

    (void)retk_binary_sha256(binary, hex, sizeof(hex));
    (void)retk_binary_format(binary, &format);
    (void)retk_binary_arch(binary, &arch);
    (void)retk_binary_path(binary);

    if (retk_binary_entry(binary, &value) == RETK_OK) {
        (void)retk_binary_read(binary, value, scratch, sizeof(scratch), &read);
    }
    if (retk_binary_default_code_address(binary, &value) == RETK_OK) {
        (void)retk_binary_read(binary, value, scratch, sizeof(scratch), &read);
    }
    (void)retk_binary_read(binary, probe_va, scratch, sizeof(scratch), &read);
    /* Out-of-range index: must be RETK_E_NOT_FOUND, never a fault. */
    (void)retk_binary_section_at(binary, retk_binary_section_count(binary),
                                 &section);
    (void)retk_binary_symbol_at(binary, retk_binary_symbol_count(binary),
                                &symbol);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    retk_binary_t *binary = NULL;
    uint64_t probe_va = 0;

    if (fuzz_ctx == NULL || size == 0u || size > RETK_FUZZ_MAX_INPUT) {
        return 0;
    }
    if (size >= sizeof(probe_va)) {
        memcpy(&probe_va, data, sizeof(probe_va));
    }

    if (retk_binary_open_memory(fuzz_ctx, data, size, &binary) != RETK_OK) {
        return 0;
    }
    fuzz_walk(binary, probe_va);
    retk_binary_close(binary);
    return 0;
}
