#include "internal/decompiler_internal.h"

#include <stdio.h>
#include <string.h>

static int append(char *buf, size_t cap, size_t *used,
                  const char *text, size_t len)
{
    if (*used >= cap || len > cap - 1u - *used) {
        return 0;
    }
    memcpy(buf + *used, text, len);
    *used += len;
    buf[*used] = '\0';
    return 1;
}

retk_status_t retk_pseudocode_annotate(const retk_sidecar_result_t *result,
                                       char *buf, size_t cap, size_t *used)
{
    char header[160];
    double confidence;
    int n;

    if (used == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *used = 0;
    if (result == NULL || buf == NULL || cap == 0u ||
        result->pseudocode == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    buf[0] = '\0';

    confidence = result->confidence;
    if (confidence < 0.0) { confidence = 0.0; }
    if (confidence > 1.0) { confidence = 1.0; }

    n = snprintf(header, sizeof(header),
                 "/* origin:%s confidence:%.2f address:0x%llx */\n",
                 result->engine == NULL ? "unknown" : result->engine,
                 confidence, (unsigned long long)result->address);
    if (n < 0 || (size_t)n >= sizeof(header)) {
        return RETK_E_INTERNAL;
    }
    if (!append(buf, cap, used, header, (size_t)n) ||
        !append(buf, cap, used, result->pseudocode,
                strlen(result->pseudocode))) {
        return RETK_E_OUT_OF_MEMORY;
    }
    return RETK_OK;
}
