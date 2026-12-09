/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_VERSION_H
#define RETK_VERSION_H

#define RETK_VERSION_MAJOR 0
#define RETK_VERSION_MINOR 2
#define RETK_VERSION_PATCH 0
#define RETK_VERSION_STRING "0.2.0"

/* ABI tag negotiated by the C API and reported by `retk caps`. */
#define RETK_ABI_VERSION "0.1.0"

#ifdef __cplusplus
extern "C" {
#endif

const char *retk_version_string(void);

#ifdef __cplusplus
}
#endif

#endif /* RETK_VERSION_H */
