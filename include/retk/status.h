/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_STATUS_H
#define RETK_STATUS_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Every public entry point returns this type. No public function signals
 * failure through a sentinel pointer or a bare int.
 */
typedef enum {
    RETK_OK = 0,
    RETK_E_INVALID_ARGUMENT,
    RETK_E_OUT_OF_MEMORY,
    RETK_E_IO,
    RETK_E_UNSUPPORTED,
    RETK_E_FORMAT,
    RETK_E_ARCH,
    RETK_E_PERMISSION,
    RETK_E_NOT_FOUND,
    RETK_E_STATE,
    RETK_E_TIMEOUT,
    RETK_E_CANCELLED,
    RETK_E_INTERNAL
} retk_status_t;

const char *retk_status_string(retk_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* RETK_STATUS_H */
