/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_BINARY_H
#define RETK_BINARY_H

#include <stddef.h>
#include <stdint.h>

#include "retk/status.h"
#include "retk/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    RETK_FORMAT_UNKNOWN = 0,
    RETK_FORMAT_ELF,
    RETK_FORMAT_PE
} retk_format_t;

typedef enum {
    RETK_ARCH_UNKNOWN = 0,
    RETK_ARCH_X86,
    RETK_ARCH_X86_64,
    RETK_ARCH_ARM64,
    RETK_ARCH_ARM,
    RETK_ARCH_THUMB
} retk_arch_t;

typedef enum {
    RETK_ENDIAN_UNKNOWN = 0,
    RETK_ENDIAN_LITTLE,
    RETK_ENDIAN_BIG
} retk_endian_t;

/*
 * Symbol kinds as reported by the loader. RETK_SYMBOL_NOTYPE covers symbols
 * the object format describes without a function/object distinction.
 */
typedef enum {
    RETK_SYMBOL_UNKNOWN = 0,
    RETK_SYMBOL_FUNCTION,
    RETK_SYMBOL_OBJECT,
    RETK_SYMBOL_NOTYPE
} retk_symbol_kind_t;

/*
 * Borrowed view of a section header. `name` points into the binary's private
 * buffer and stays valid until retk_binary_close().
 *
 * ELF: `va` is sh_addr, `offset` sh_offset, `size` sh_size, `type` sh_type,
 * `flags` sh_flags. PE: `va` is ImageBase + VirtualAddress, `offset` is
 * PointerToRawData, `size` is SizeOfRawData, `type` is 0 and `flags` carries
 * the section Characteristics.
 */
typedef struct {
    const char *name;
    uint64_t    va;
    uint64_t    offset;
    uint64_t    size;
    uint32_t    type;
    uint64_t    flags;
} retk_section_t;

/*
 * Borrowed view of a symbol. Only named, defined symbols are reported.
 * `binding` is the object-format binding (ELF: 0 local, 1 global, 2 weak).
 * PE exports are reported with kind RETK_SYMBOL_NOTYPE, size 0 and binding 1;
 * forwarder exports are not reported.
 */
typedef struct {
    const char         *name;
    uint64_t            va;
    uint64_t            size;
    retk_symbol_kind_t  kind;
    uint16_t            section_index;
    uint8_t             binding;
} retk_symbol_t;

/*
 * Borrowed view of an import. `name` is NULL when the import is by ordinal;
 * `module` and `name` point into the binary's private buffer.
 */
typedef struct {
    const char *module;
    const char *name;
    uint64_t    iat_va;
    uint16_t    ordinal;
    uint8_t     by_ordinal;
} retk_import_t;

/*
 * Borrowed view of an extracted string. `bytes` is not NUL-terminated by
 * contract; read exactly `length` bytes. The view is valid until
 * retk_binary_close(). Only printable ASCII runs (0x20..0x7E) of at least
 * four bytes are reported, in section/segment file order.
 */
typedef struct {
    const char *bytes;
    uint64_t    va;
    uint32_t    length;
} retk_string_t;

/*
 * Opens a binary read-only without executing it. File bytes are mapped as
 * read-only data and remain available until retk_binary_close().
 *
 * Ownership: caller closes with retk_binary_close().
 */
retk_status_t retk_binary_open(retk_context_t *ctx, const char *path,
                               retk_binary_t **out);

/*
 * Opens an image that already lives in memory: the bytes of an upload, a
 * fuzzing input, or a buffer read from elsewhere. The loader never copies,
 * maps or executes them; `data` is borrowed and must stay valid and
 * unmodified until retk_binary_close(). Ownership: caller closes.
 *
 * `retk_binary_path()` returns NULL for a memory-backed handle, since there
 * is no file behind it. Parsing is identical to retk_binary_open(): a buffer
 * that is neither ELF nor PE reports RETK_E_FORMAT, and every bounds check
 * applies to `size` instead of a file length.
 */
retk_status_t retk_binary_open_memory(retk_context_t *ctx, const void *data,
                                      size_t size, retk_binary_t **out);
void          retk_binary_close(retk_binary_t *binary);

/*
 * Reads file-backed bytes for [va, va+len). The loader never executes the
 * target; the data is served from its read-only file mapping. `.bss` ranges
 * are not backed by file data and report
 * RETK_E_NOT_FOUND.
 *
 * `*out_read` receives the number of bytes actually copied; a request that
 * spans the end of a segment is truncated rather than rejected. Returns
 * RETK_E_NOT_FOUND only when nothing could be read.
 */
retk_status_t retk_binary_read(const retk_binary_t *binary, uint64_t va,
                               void *dst, size_t len, size_t *out_read);

retk_status_t retk_binary_entry(const retk_binary_t *binary, uint64_t *out);
retk_status_t retk_binary_format(const retk_binary_t *binary,
                                 retk_format_t *out);
retk_status_t retk_binary_arch(const retk_binary_t *binary, retk_arch_t *out);
const char   *retk_binary_path(const retk_binary_t *binary);

/*
 * Section and symbol enumeration. Order is loader-defined: sections keep file
 * order, symbols are sorted by virtual address and then by name, with exact
 * duplicates collapsed (a global definition wins over a local one).
 *
 * An index outside [0, count) returns RETK_E_NOT_FOUND; a NULL handle or
 * output buffer returns RETK_E_INVALID_ARGUMENT. The first string count or
 * lookup triggers string extraction; failures do not prevent opening or
 * inspecting other binary metadata.
 */
size_t        retk_binary_section_count(const retk_binary_t *binary);
retk_status_t retk_binary_section_at(const retk_binary_t *binary, size_t index,
                                     retk_section_t *out);
size_t        retk_binary_symbol_count(const retk_binary_t *binary);
retk_status_t retk_binary_symbol_at(const retk_binary_t *binary, size_t index,
                                    retk_symbol_t *out);

/*
 * Import enumeration (ELF: not populated yet; PE: import directory).
 * Index outside [0, count) returns RETK_E_NOT_FOUND.
 */
size_t        retk_binary_import_count(const retk_binary_t *binary);
retk_status_t retk_binary_import_at(const retk_binary_t *binary, size_t index,
                                    retk_import_t *out);

/*
 * String enumeration lazily scans file-backed non-executable segments.
 * Index outside [0, count) returns RETK_E_NOT_FOUND.
 */
size_t        retk_binary_string_count(const retk_binary_t *binary);
retk_status_t retk_binary_prepare_strings(const retk_binary_t *binary);
retk_status_t retk_binary_string_at(const retk_binary_t *binary, size_t index,
                                    retk_string_t *out);

/*
 * SHA-256 of the mapped file bytes, lowercase hex, NUL
 * terminated. `out_size` must be at least RETK_SHA256_HEX_SIZE.
 */
#define RETK_SHA256_HEX_SIZE 65u
retk_status_t retk_binary_sha256(const retk_binary_t *binary, char *out_hex,
                                 size_t out_size);

retk_status_t retk_binary_default_code_address(const retk_binary_t *binary,
                                               uint64_t *out);

#ifdef __cplusplus
}
#endif

#endif /* RETK_BINARY_H */
