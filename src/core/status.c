/* SPDX-License-Identifier: Apache-2.0 */
#include "retk/status.h"

const char *retk_status_string(retk_status_t status)
{
    switch (status) {
    case RETK_OK:
        return "ok";
    case RETK_E_INVALID_ARGUMENT:
        return "invalid argument";
    case RETK_E_OUT_OF_MEMORY:
        return "out of memory";
    case RETK_E_IO:
        return "i/o error";
    case RETK_E_UNSUPPORTED:
        return "unsupported";
    case RETK_E_FORMAT:
        return "malformed input";
    case RETK_E_ARCH:
        return "unsupported architecture";
    case RETK_E_PERMISSION:
        return "permission denied";
    case RETK_E_NOT_FOUND:
        return "not found";
    case RETK_E_STATE:
        return "invalid state";
    case RETK_E_TIMEOUT:
        return "timed out";
    case RETK_E_CANCELLED:
        return "cancelled";
    case RETK_E_INTERNAL:
        return "internal error";
    default:
        return "unknown status";
    }
}
