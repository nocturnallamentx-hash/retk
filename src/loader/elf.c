/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "loader/elf_internal.h"
#include "loader/internal.h"

static retk_arch_t retk_elf_arch(uint16_t machine)
{
    switch (machine) {
    case RETK_ELF_EM_386:
        return RETK_ARCH_X86;
    case RETK_ELF_EM_X86_64:
        return RETK_ARCH_X86_64;
    case RETK_ELF_EM_AARCH64:
        return RETK_ARCH_ARM64;
    case RETK_ELF_EM_ARM:
        return RETK_ARCH_ARM;
    default:
        return RETK_ARCH_UNKNOWN;
    }
}

retk_status_t retk_elf_read_header(const uint8_t *file, size_t size,
                                   retk_elf_ehdr_t *out)
{
    uint8_t elf_class;
    uint32_t version;

    if (file == NULL || out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));

    if (size < 16u) {
        retk_error_set(RETK_E_FORMAT, "truncated ELF identification");
        return RETK_E_FORMAT;
    }
    if (memcmp(file, "\x7f" "ELF", 4) != 0) {
        retk_error_set(RETK_E_FORMAT, "not an ELF image");
        return RETK_E_FORMAT;
    }

    elf_class = file[4];
    if (elf_class != RETK_ELF_CLASS32 && elf_class != RETK_ELF_CLASS64) {
        retk_error_set(RETK_E_ARCH, "unknown ELF class %u",
                       (unsigned)elf_class);
        return RETK_E_ARCH;
    }
    if (file[5] != RETK_ELF_DATA_LSB && file[5] != RETK_ELF_DATA_MSB) {
        retk_error_set(RETK_E_FORMAT, "unknown ELF data encoding %u",
                       (unsigned)file[5]);
        return RETK_E_FORMAT;
    }
    if (file[6] != 1u) {
        retk_error_set(RETK_E_FORMAT,
                       "unsupported ELF identification version");
        return RETK_E_FORMAT;
    }

    out->elf_class = elf_class;
    out->little_endian = file[5] == RETK_ELF_DATA_LSB ? 1u : 0u;

    if (elf_class == RETK_ELF_CLASS64) {
        if (size < RETK_ELF_HEADER64_SIZE) {
            retk_error_set(RETK_E_FORMAT, "truncated ELF64 header");
            return RETK_E_FORMAT;
        }
        out->type = retk_elf_rd16_order(file + 16, out->little_endian);
        out->machine = retk_elf_rd16_order(file + 18, out->little_endian);
        version = retk_elf_rd32_order(file + 20, out->little_endian);
        out->entry = retk_elf_rd64_order(file + 24, out->little_endian);
        out->phoff = retk_elf_rd64_order(file + 32, out->little_endian);
        out->shoff = retk_elf_rd64_order(file + 40, out->little_endian);
        out->phentsize = retk_elf_rd16_order(file + 54, out->little_endian);
        out->phnum = retk_elf_rd16_order(file + 56, out->little_endian);
        out->shentsize = retk_elf_rd16_order(file + 58, out->little_endian);
        out->shnum = retk_elf_rd16_order(file + 60, out->little_endian);
        out->shstrndx = retk_elf_rd16_order(file + 62, out->little_endian);
    } else {
        if (size < RETK_ELF_HEADER32_SIZE) {
            retk_error_set(RETK_E_FORMAT, "truncated ELF32 header");
            return RETK_E_FORMAT;
        }
        out->type = retk_elf_rd16_order(file + 16, out->little_endian);
        out->machine = retk_elf_rd16_order(file + 18, out->little_endian);
        version = retk_elf_rd32_order(file + 20, out->little_endian);
        out->entry = retk_elf_rd32_order(file + 24, out->little_endian);
        out->phoff = retk_elf_rd32_order(file + 28, out->little_endian);
        out->shoff = retk_elf_rd32_order(file + 32, out->little_endian);
        out->phentsize = retk_elf_rd16_order(file + 42, out->little_endian);
        out->phnum = retk_elf_rd16_order(file + 44, out->little_endian);
        out->shentsize = retk_elf_rd16_order(file + 46, out->little_endian);
        out->shnum = retk_elf_rd16_order(file + 48, out->little_endian);
        out->shstrndx = retk_elf_rd16_order(file + 50, out->little_endian);
    }

    if (version != 1u) {
        retk_error_set(RETK_E_FORMAT, "unsupported ELF version");
        return RETK_E_FORMAT;
    }
    if (out->type != RETK_ELF_ET_EXEC && out->type != RETK_ELF_ET_DYN) {
        retk_error_set(RETK_E_FORMAT,
                       "ELF type %u is not executable or shared object",
                       (unsigned)out->type);
        return RETK_E_FORMAT;
    }
    return RETK_OK;
}

retk_status_t retk_elf_parse(retk_binary_t *binary)
{
    const uint8_t *file;
    size_t size;
    retk_elf_ehdr_t header;
    uint16_t program_header_size;
    size_t index;
    size_t segment_count = 0;
    retk_segment_t *segments;
    retk_status_t status;

    if (binary == NULL || binary->file == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    file = binary->file;
    size = binary->file_size;

    status = retk_elf_read_header(file, size, &header);
    if (status != RETK_OK) {
        return status;
    }

    binary->arch = retk_elf_arch(header.machine);
    if (binary->arch == RETK_ARCH_UNKNOWN) {
        retk_error_set(RETK_E_ARCH, "unsupported ELF machine %u",
                       (unsigned)header.machine);
        return RETK_E_ARCH;
    }
    if (header.elf_class == RETK_ELF_CLASS32 &&
        header.machine == RETK_ELF_EM_X86_64) {
        retk_error_set(RETK_E_ARCH, "ELF32 image with a 64-bit machine type");
        return RETK_E_ARCH;
    }
    if (header.elf_class == RETK_ELF_CLASS64 &&
        header.machine == RETK_ELF_EM_386) {
        retk_error_set(RETK_E_ARCH, "ELF64 image with a 32-bit machine type");
        return RETK_E_ARCH;
    }

    program_header_size = header.elf_class == RETK_ELF_CLASS64
                              ? RETK_ELF_PROGRAM_HEADER64_SIZE
                              : RETK_ELF_PROGRAM_HEADER32_SIZE;
    if (header.phentsize != program_header_size) {
        retk_error_set(RETK_E_FORMAT, "unexpected program header size %u",
                       (unsigned)header.phentsize);
        return RETK_E_FORMAT;
    }
    if (header.phnum == 0u) {
        retk_error_set(RETK_E_FORMAT, "ELF has no program headers");
        return RETK_E_FORMAT;
    }
    if (header.phnum > RETK_LOADER_MAX_SEGMENTS) {
        retk_error_set(RETK_E_FORMAT,
                       "ELF program header count %u exceeds limit",
                       (unsigned)header.phnum);
        return RETK_E_FORMAT;
    }
    if (!retk_elf_range_ok(
            header.phoff, (uint64_t)header.phnum * program_header_size,
            size)) {
        retk_error_set(RETK_E_FORMAT, "program header table outside file");
        return RETK_E_FORMAT;
    }

    segments = (retk_segment_t *)calloc(header.phnum, sizeof(*segments));
    if (segments == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "segment table allocation failed");
        return RETK_E_OUT_OF_MEMORY;
    }

    for (index = 0; index < header.phnum; index++) {
        const uint8_t *entry =
            file + header.phoff + index * program_header_size;
        uint32_t p_type = retk_elf_rd32_order(entry, header.little_endian);
        uint64_t p_offset;
        uint64_t p_vaddr;
        uint64_t p_filesz;
        uint64_t p_memsz;
        uint32_t p_flags;

        if (p_type != RETK_ELF_PT_LOAD) {
            continue;
        }

        if (header.elf_class == RETK_ELF_CLASS64) {
            p_flags = retk_elf_rd32_order(entry + 4, header.little_endian);
            p_offset = retk_elf_rd64_order(entry + 8, header.little_endian);
            p_vaddr = retk_elf_rd64_order(entry + 16, header.little_endian);
            p_filesz = retk_elf_rd64_order(entry + 32, header.little_endian);
            p_memsz = retk_elf_rd64_order(entry + 40, header.little_endian);
        } else {
            p_offset = retk_elf_rd32_order(entry + 4, header.little_endian);
            p_vaddr = retk_elf_rd32_order(entry + 8, header.little_endian);
            p_filesz = retk_elf_rd32_order(entry + 16, header.little_endian);
            p_memsz = retk_elf_rd32_order(entry + 20, header.little_endian);
            p_flags = retk_elf_rd32_order(entry + 24, header.little_endian);
        }

        if (p_filesz > p_memsz) {
            retk_error_set(RETK_E_FORMAT,
                           "PT_LOAD filesz exceeds memsz at index %zu", index);
            free(segments);
            return RETK_E_FORMAT;
        }
        if (!retk_elf_range_ok(p_offset, p_filesz, size)) {
            retk_error_set(RETK_E_FORMAT,
                           "PT_LOAD file range outside image at index %zu",
                           index);
            free(segments);
            return RETK_E_FORMAT;
        }
        if (p_memsz > UINT64_MAX - p_vaddr) {
            retk_error_set(RETK_E_FORMAT,
                           "PT_LOAD virtual range overflows at index %zu",
                           index);
            free(segments);
            return RETK_E_FORMAT;
        }

        segments[segment_count].vaddr = p_vaddr;
        segments[segment_count].offset = p_offset;
        segments[segment_count].filesz = p_filesz;
        segments[segment_count].memsz = p_memsz;
        segments[segment_count].flags = p_flags;
        segment_count++;
    }

    if (segment_count == 0u) {
        retk_error_set(RETK_E_FORMAT, "ELF has no loadable segments");
        free(segments);
        return RETK_E_FORMAT;
    }

    binary->format = RETK_FORMAT_ELF;
    binary->little_endian = header.little_endian;
    binary->entry = header.entry;
    if (binary->arch == RETK_ARCH_ARM && (binary->entry & 1u) != 0u) {
        binary->arch = RETK_ARCH_THUMB;
        binary->entry &= ~UINT64_C(1);
    }
    binary->segments = segments;
    binary->segment_count = segment_count;

    status = retk_elf_parse_sections(binary);
    if (status != RETK_OK) {
        return status;
    }
    return retk_elf_parse_imports(binary);
}
