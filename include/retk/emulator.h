/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_EMULATOR_H
#define RETK_EMULATOR_H

#include <stddef.h>
#include <stdint.h>

#include "retk/binary.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    RETK_EMU_MEM_READ = 1u,
    RETK_EMU_MEM_WRITE = 2u,
    RETK_EMU_MEM_EXEC = 4u
} retk_emulator_memory_permission_t;

typedef struct {
    uint64_t program_counter;
    size_t instructions_executed;
    int32_t engine_error;
    int timed_out;
} retk_emulator_result_t;

int retk_emulator_available(void);
retk_status_t retk_emulator_create(retk_arch_t arch, retk_emulator_t **out);
void retk_emulator_destroy(retk_emulator_t *emulator);
retk_status_t retk_emulator_map(retk_emulator_t *emulator, uint64_t address,
                                size_t size, uint32_t permissions);
retk_status_t retk_emulator_read(retk_emulator_t *emulator, uint64_t address,
                                 void *buffer, size_t size);
retk_status_t retk_emulator_write(retk_emulator_t *emulator, uint64_t address,
                                  const void *buffer, size_t size);
retk_status_t retk_emulator_register_get(retk_emulator_t *emulator,
                                        const char *name, uint64_t *out);
retk_status_t retk_emulator_register_set(retk_emulator_t *emulator,
                                        const char *name, uint64_t value);
retk_status_t retk_emulator_run(retk_emulator_t *emulator, uint64_t begin,
                                uint64_t until, uint32_t timeout_ms,
                                size_t instruction_limit,
                                retk_emulator_result_t *out);

#ifdef __cplusplus
}
#endif

#endif
