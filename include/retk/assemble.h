/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_ASSEMBLE_H
#define RETK_ASSEMBLE_H

#include <stddef.h>
#include <stdint.h>

#include "retk/binary.h"

#ifdef __cplusplus
extern "C" {
#endif

int retk_assembler_available(void);
retk_status_t retk_assemble(retk_arch_t arch, uint64_t address,
                            const char *assembly, uint8_t **out_bytes,
                            size_t *out_size, size_t *out_statements,
                            int32_t *out_engine_error);
void retk_assemble_free(uint8_t *bytes);

#ifdef __cplusplus
}
#endif

#endif
