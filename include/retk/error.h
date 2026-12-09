/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_ERROR_H
#define RETK_ERROR_H

#include <stdint.h>

#include "retk/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RETK_ERROR_MESSAGE_MAX 256

/*
 * Detail for the most recent failed call on this thread. The struct is
 * owned by the library and stays valid until the next failure on the same
 * thread, so copy anything you need to keep.
 */
typedef struct {
    retk_status_t code;
    int           has_address;
    uint64_t      address;
    char          message[RETK_ERROR_MESSAGE_MAX];
} retk_error_t;

const retk_error_t *retk_last_error(void);
void                retk_error_clear(void);

#ifdef __cplusplus
}
#endif

#endif /* RETK_ERROR_H */
