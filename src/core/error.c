/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <string.h>

#include "core/internal.h"
#include "retk/error.h"

static RETK_THREAD_LOCAL retk_error_t retk_tls_error;

const retk_error_t *retk_last_error(void)
{
    return &retk_tls_error;
}

void retk_error_clear(void)
{
    memset(&retk_tls_error, 0, sizeof(retk_tls_error));
}

void retk_error_vset(retk_status_t code, int has_address, uint64_t address,
                     const char *fmt, va_list ap)
{
    retk_error_t *error = &retk_tls_error;

    error->code = code;
    error->has_address = has_address;
    error->address = address;
    error->message[0] = '\0';

    if (fmt != NULL) {
        (void)vsnprintf(error->message, sizeof(error->message), fmt, ap);
    }
}

void retk_error_set(retk_status_t code, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    retk_error_vset(code, 0, 0, fmt, ap);
    va_end(ap);
}

void retk_error_set_address(retk_status_t code, uint64_t address,
                            const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    retk_error_vset(code, 1, address, fmt, ap);
    va_end(ap);
}
