/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_ELF_INTERNAL_H
#define RETK_ELF_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "retk/status.h"

#define RETK_ELF_HEADER32_SIZE 52u
#define RETK_ELF_HEADER64_SIZE 64u
#define RETK_ELF_PROGRAM_HEADER32_SIZE 32u
#define RETK_ELF_PROGRAM_HEADER64_SIZE 56u
#define RETK_ELF_SECTION_HEADER32_SIZE 40u
#define RETK_ELF_SECTION_HEADER64_SIZE 64u
#define RETK_ELF_SYMBOL32_SIZE 16u
#define RETK_ELF_SYMBOL64_SIZE 24u

#define RETK_ELF_CLASS32 1u
#define RETK_ELF_CLASS64 2u
#define RETK_ELF_DATA_LSB 1u

#define RETK_ELF_ET_EXEC 2u
#define RETK_ELF_ET_DYN 3u

#define RETK_ELF_PT_LOAD 1u

#define RETK_ELF_EM_386 3u
#define RETK_ELF_EM_X86_64 62u
#define RETK_ELF_EM_AARCH64 183u

#define RETK_ELF_SHT_NULL 0u
#define RETK_ELF_SHT_PROGBITS 1u
#define RETK_ELF_SHT_SYMTAB 2u
#define RETK_ELF_SHT_STRTAB 3u
#define RETK_ELF_SHT_NOBITS 8u
#define RETK_ELF_SHT_DYNSYM 11u

#define RETK_ELF_SHT_NULL_INDEX 0u
#define RETK_ELF_SHN_UNDEF 0u
#define RETK_ELF_SHN_XINDEX 0xffffu

#define RETK_ELF_STT_OBJECT 1u
#define RETK_ELF_STT_FUNC 2u
#define RETK_ELF_STT_GNU_IFUNC 10u

/* Normalized ELF header; offsets differ between class 32 and 64. */
typedef struct {
    uint8_t  elf_class;
    uint8_t  little_endian;
    uint16_t type;
    uint16_t machine;
    uint64_t entry;
    uint64_t phoff;
    uint64_t shoff;
    uint16_t phentsize;
    uint16_t phnum;
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
} retk_elf_ehdr_t;

static inline uint16_t retk_elf_rd16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t retk_elf_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t retk_elf_rd64(const uint8_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static inline int retk_elf_range_ok(uint64_t offset, uint64_t length,
                                    size_t size)
{
    return offset <= (uint64_t)size && length <= (uint64_t)size - offset;
}

/*
 * Validates the ELF identification and normalizes the header fields. Rejects
 * unknown classes, big-endian images, and object types other than ET_EXEC and
 * ET_DYN. Shared by the segment and section parsers.
 */
retk_status_t retk_elf_read_header(const uint8_t *file, size_t size,
                                   retk_elf_ehdr_t *out);

#endif /* RETK_ELF_INTERNAL_H */
