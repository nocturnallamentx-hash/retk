#include "internal/analysis_internal.h"

#include <stdlib.h>
#include <string.h>

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

retk_status_t retk_signature_parse(const char *text, retk_signature_t *out)
{
    if (text == NULL || out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));

    while (*text != '\0') {
        int hi;
        int lo;

        while (*text == ' ' || *text == '\t') {
            ++text;
        }
        if (*text == '\0') {
            break;
        }
        if (out->len >= RETK_SIGNATURE_MAX_BYTES) {
            return RETK_E_FORMAT;
        }
        if (text[0] == '?' && text[1] == '?') {
            out->mask[out->len] = 0u;
            text += 2;
        } else {
            hi = hex_value(text[0]);
            lo = hex_value((text[0] != '\0') ? text[1] : '\0');
            if (hi < 0 || lo < 0) {
                return RETK_E_FORMAT;
            }
            out->bytes[out->len] = (uint8_t)((hi << 4) | lo);
            out->mask[out->len] = 1u;
            text += 2;
        }
        ++out->len;
        if (*text != '\0' && *text != ' ' && *text != '\t') {
            return RETK_E_FORMAT;
        }
    }
    if (out->len == 0u) {
        return RETK_E_FORMAT;
    }
    return RETK_OK;
}

void retk_signature_free(uint64_t *hits)
{
    free(hits);
}

retk_status_t retk_signature_scan(const uint8_t *code, size_t len,
                                  uint64_t base, const retk_signature_t *sig,
                                  uint64_t **out_hits, size_t *out_count)
{
    uint64_t *hits = NULL;
    size_t count = 0;
    size_t capacity;
    size_t offset;

    if (out_hits == NULL || out_count == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out_hits = NULL;
    *out_count = 0;
    if (code == NULL || sig == NULL || sig->len == 0u ||
        sig->len > RETK_SIGNATURE_MAX_BYTES) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (len < sig->len) {
        return RETK_OK;
    }

    capacity = len - sig->len + 1u;
    if (capacity > (size_t)RETK_ANALYSIS_MAX_ITEMS) {
        capacity = (size_t)RETK_ANALYSIS_MAX_ITEMS;
    }
    if (capacity > SIZE_MAX / sizeof(*hits)) {
        return RETK_E_OUT_OF_MEMORY;
    }
    hits = (uint64_t *)malloc(capacity * sizeof(*hits));
    if (hits == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }

    for (offset = 0; offset + sig->len <= len && count < capacity; ++offset) {
        size_t i;
        int match = 1;

        for (i = 0; i < sig->len; ++i) {
            if (sig->mask[i] && code[offset + i] != sig->bytes[i]) {
                match = 0;
                break;
            }
        }
        if (match) {
            hits[count++] = base + (uint64_t)offset;
        }
    }
    if (count == 0u) {
        free(hits);
        return RETK_OK;
    }
    *out_hits = hits;
    *out_count = count;
    return RETK_OK;
}

retk_status_t retk_analysis_scan_signature(const retk_analysis_t *a,
                                           const retk_signature_t *sig,
                                           uint64_t **out_hits,
                                           size_t *out_count)
{
    uint8_t *bytes;
    size_t total = 0;
    size_t i;
    uint64_t expected;
    retk_status_t st;

    if (out_hits == NULL || out_count == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out_hits = NULL;
    *out_count = 0;
    if (a == NULL || sig == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (a->insn_count == 0u) {
        return RETK_OK;
    }

    expected = a->insns[0].address;
    for (i = 0; i < a->insn_count; ++i) {
        const retk_insn_t *insn = &a->insns[i];

        if (insn->size == 0u || insn->size > sizeof(insn->raw) ||
            insn->address != expected) {
            return RETK_E_STATE;
        }
        expected += insn->size;
        if (total > (size_t)RETK_SCAN_MAX_BYTES - insn->size) {
            return RETK_E_UNSUPPORTED;
        }
        total += insn->size;
    }

    bytes = (uint8_t *)malloc(total);
    if (bytes == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    total = 0;
    for (i = 0; i < a->insn_count; ++i) {
        memcpy(bytes + total, a->insns[i].raw, a->insns[i].size);
        total += a->insns[i].size;
    }
    st = retk_signature_scan(bytes, total, a->insns[0].address, sig,
                             out_hits, out_count);
    free(bytes);
    return st;
}
