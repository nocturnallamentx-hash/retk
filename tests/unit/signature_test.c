#include "analysis/internal/analysis_internal.h"

#include <stdio.h>
#include <string.h>

#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__);      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

static void raw_insn(retk_insn_t *insn, uint64_t address,
                     const uint8_t *bytes, uint8_t size)
{
    memset(insn, 0, sizeof(*insn));
    insn->address = address;
    insn->size = size;
    memcpy(insn->raw, bytes, size);
    insn->opcode = RETK_OP_NOP;
}

int main(void)
{
    const uint8_t blob[] = {
        0x55, 0x48, 0x89, 0xde, 0xad, 0x55, 0x48, 0x89, 0xcc, 0xe5
    };
    const uint8_t first[] = { 0x55, 0x48, 0x89 };
    const uint8_t second[] = { 0xde, 0xad };
    retk_signature_t sig;
    retk_insn_t code[2];
    retk_analysis_t *a = NULL;
    uint64_t *hits = NULL;
    size_t count = 0;
    retk_status_t st;

    CHECK(retk_signature_parse("55 48 89 ?? e5", &sig) == RETK_OK);
    CHECK(sig.len == 5u);
    CHECK(sig.mask[0] == 1u && sig.mask[3] == 0u && sig.mask[4] == 1u);
    CHECK(sig.bytes[0] == 0x55u && sig.bytes[4] == 0xe5u);

    st = retk_signature_scan(blob, sizeof(blob), 0x2000u, &sig,
                             &hits, &count);
    CHECK(st == RETK_OK);
    CHECK(count == 1u);
    CHECK(hits[0] == 0x2005u);
    retk_signature_free(hits);
    hits = NULL;

    CHECK(retk_signature_parse("55 ZZ", &sig) == RETK_E_FORMAT);
    CHECK(retk_signature_parse("", &sig) == RETK_E_FORMAT);
    CHECK(retk_signature_parse(NULL, &sig) == RETK_E_INVALID_ARGUMENT);
    CHECK(retk_signature_parse("55", NULL) == RETK_E_INVALID_ARGUMENT);

    CHECK(retk_signature_parse("ff ff ff ff ff ff", &sig) == RETK_OK);
    st = retk_signature_scan(blob, sizeof(blob), 0u, &sig, &hits, &count);
    CHECK(st == RETK_OK && count == 0u && hits == NULL);

    CHECK(retk_signature_parse("55 48 89 ?? ??", &sig) == RETK_OK);
    raw_insn(&code[0], 0x3000u, first, 3u);
    raw_insn(&code[1], 0x3003u, second, 2u);
    CHECK(retk_analysis_create(code, 2u, 0x3000u, &a) == RETK_OK);
    st = retk_analysis_scan_signature(a, &sig, &hits, &count);
    CHECK(st == RETK_OK);
    CHECK(count == 1u && hits[0] == 0x3000u);
    retk_signature_free(hits);
    retk_analysis_destroy(a);

    puts("signature_test: ok");
    return 0;
}
