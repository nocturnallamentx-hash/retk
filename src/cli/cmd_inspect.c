/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli/cli.h"
#include "core/internal.h"

#define RETK_CLI_LIST_DEFAULT 256u
#define RETK_CLI_LIST_MAX (1u << 20)

typedef enum {
    RETK_CLI_INFO = 0,
    RETK_CLI_SECTIONS,
    RETK_CLI_SYMBOLS,
    RETK_CLI_IMPORTS,
    RETK_CLI_STRINGS
} retk_cli_inspect_kind_t;

static int parse_size(const char *text, size_t *out, int allow_zero)
{
    char *end = NULL;
    unsigned long long value;

    if (text == NULL || out == NULL || text[0] == '-' || text[0] == '\0') {
        return 0;
    }
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno == ERANGE || end == text || *end != '\0' ||
        (!allow_zero && value == 0u) || value > SIZE_MAX) {
        return 0;
    }
    *out = (size_t)value;
    return 1;
}

static const char *format_name(retk_format_t format)
{
    switch (format) {
    case RETK_FORMAT_ELF:
        return "ELF";
    case RETK_FORMAT_PE:
        return "PE";
    default:
        return "unknown";
    }
}

static const char *arch_name(retk_arch_t arch)
{
    switch (arch) {
    case RETK_ARCH_X86:
        return "x86";
    case RETK_ARCH_X86_64:
        return "x86_64";
    case RETK_ARCH_ARM64:
        return "aarch64";
    case RETK_ARCH_ARM:
        return "arm";
    case RETK_ARCH_THUMB:
        return "thumb";
    default:
        return "unknown";
    }
}

static const char *symbol_kind_name(retk_symbol_kind_t kind)
{
    switch (kind) {
    case RETK_SYMBOL_FUNCTION:
        return "function";
    case RETK_SYMBOL_OBJECT:
        return "object";
    case RETK_SYMBOL_NOTYPE:
        return "notype";
    default:
        return "unknown";
    }
}

static int matches(const char *text, const char *filter)
{
    return filter == NULL ||
           (text != NULL && strstr(text, filter) != NULL);
}

static int item_matches(const retk_binary_t *binary,
                        retk_cli_inspect_kind_t kind, size_t index,
                        const char *filter, retk_status_t *status)
{
    if (filter == NULL) {
        return 1;
    }
    if (kind == RETK_CLI_SECTIONS) {
        retk_section_t item;

        *status = retk_binary_section_at(binary, index, &item);
        return *status == RETK_OK && matches(item.name, filter);
    }
    if (kind == RETK_CLI_SYMBOLS) {
        retk_symbol_t item;

        *status = retk_binary_symbol_at(binary, index, &item);
        return *status == RETK_OK && matches(item.name, filter);
    }
    if (kind == RETK_CLI_IMPORTS) {
        retk_import_t item;

        *status = retk_binary_import_at(binary, index, &item);
        return *status == RETK_OK &&
               (matches(item.name, filter) || matches(item.module, filter));
    }
    if (kind == RETK_CLI_STRINGS) {
        retk_string_t item;
        char text[1025];

        *status = retk_binary_string_at(binary, index, &item);
        if (*status != RETK_OK) {
            return 0;
        }
        memcpy(text, item.bytes, item.length);
        text[item.length] = '\0';
        return matches(text, filter);
    }
    return 1;
}

static retk_status_t print_item(const retk_binary_t *binary,
                                retk_cli_inspect_kind_t kind, size_t index)
{
    if (kind == RETK_CLI_SECTIONS) {
        retk_section_t item;
        retk_status_t status = retk_binary_section_at(binary, index, &item);

        if (status != RETK_OK) {
            return status;
        }
        (void)printf("%zu  %-24s va=0x%016llx file=0x%016llx size=0x%llx flags=0x%llx\n",
                     index, item.name != NULL ? item.name : "",
                     (unsigned long long)item.va,
                     (unsigned long long)item.offset,
                     (unsigned long long)item.size,
                     (unsigned long long)item.flags);
        return RETK_OK;
    }
    if (kind == RETK_CLI_SYMBOLS) {
        retk_symbol_t item;
        retk_status_t status = retk_binary_symbol_at(binary, index, &item);

        if (status != RETK_OK) {
            return status;
        }
        (void)printf("%zu  0x%016llx  %-10s %s\n", index,
                     (unsigned long long)item.va,
                     symbol_kind_name(item.kind),
                     item.name != NULL ? item.name : "");
        return RETK_OK;
    }
    if (kind == RETK_CLI_IMPORTS) {
        retk_import_t item;
        retk_status_t status = retk_binary_import_at(binary, index, &item);

        if (status != RETK_OK) {
            return status;
        }
        (void)printf("%zu  iat=0x%016llx  %s!%s\n", index,
                     (unsigned long long)item.iat_va,
                     item.module != NULL ? item.module : "",
                     item.by_ordinal
                         ? "<ordinal>"
                         : (item.name != NULL ? item.name : ""));
        return RETK_OK;
    }
    {
        retk_string_t item;
        retk_status_t status = retk_binary_string_at(binary, index, &item);

        if (status != RETK_OK) {
            return status;
        }
        (void)printf("%zu  0x%016llx  ", index,
                     (unsigned long long)item.va);
        (void)fwrite(item.bytes, 1u, item.length, stdout);
        (void)fputc('\n', stdout);
        return RETK_OK;
    }
}

int retk_cmd_inspect(retk_cli_t *cli, const char *command, int argc,
                     char **argv)
{
    const char *path = NULL;
    const char *filter = NULL;
    size_t limit = RETK_CLI_LIST_DEFAULT;
    size_t page_offset = 0u;
    size_t count = 0u;
    size_t total = 0u;
    size_t returned = 0u;
    int include_hash = 0;
    int has_list_option = 0;
    int arg = 0;
    retk_cli_inspect_kind_t kind;
    retk_binary_t *binary = NULL;
    retk_status_t status;

    if (strcmp(command, "info") == 0) {
        kind = RETK_CLI_INFO;
    } else if (strcmp(command, "sections") == 0) {
        kind = RETK_CLI_SECTIONS;
    } else if (strcmp(command, "symbols") == 0) {
        kind = RETK_CLI_SYMBOLS;
    } else if (strcmp(command, "imports") == 0) {
        kind = RETK_CLI_IMPORTS;
    } else {
        kind = RETK_CLI_STRINGS;
    }

    while (arg < argc) {
        if (strcmp(argv[arg], "--hash") == 0) {
            include_hash = 1;
            arg++;
            continue;
        }
        if (strcmp(argv[arg], "--limit") == 0 ||
            strcmp(argv[arg], "--offset") == 0 ||
            strcmp(argv[arg], "--filter") == 0) {
            const char *option = argv[arg];

            has_list_option = 1;
            if (arg + 1 >= argc) {
                retk_error_set(RETK_E_INVALID_ARGUMENT,
                               "%s expects a value", option);
                return retk_cli_fail(command);
            }
            if (strcmp(option, "--limit") == 0) {
                if (!parse_size(argv[arg + 1], &limit, 0) ||
                    limit > RETK_CLI_LIST_MAX) {
                    retk_error_set(RETK_E_INVALID_ARGUMENT,
                                   "--limit expects 1..1048576");
                    return retk_cli_fail(command);
                }
            } else if (strcmp(option, "--offset") == 0) {
                if (!parse_size(argv[arg + 1], &page_offset, 1)) {
                    retk_error_set(RETK_E_INVALID_ARGUMENT,
                                   "--offset expects a non-negative integer");
                    return retk_cli_fail(command);
                }
            } else {
                filter = argv[arg + 1];
            }
            arg += 2;
            continue;
        }
        if (path != NULL) {
            retk_error_set(RETK_E_INVALID_ARGUMENT,
                           "%s accepts exactly one binary path", command);
            return retk_cli_fail(command);
        }
        path = argv[arg++];
    }
    if (path == NULL) {
        retk_error_set(RETK_E_INVALID_ARGUMENT, "missing binary path");
        return retk_cli_fail(command);
    }
    if ((include_hash && kind != RETK_CLI_INFO) ||
        (kind == RETK_CLI_INFO && has_list_option)) {
        retk_error_set(RETK_E_INVALID_ARGUMENT,
                       "--hash is only valid for info; info accepts no list options");
        return retk_cli_fail(command);
    }

    status = retk_binary_open(cli->ctx, path, &binary);
    if (status != RETK_OK) {
        return retk_cli_fail(command);
    }
    if (kind == RETK_CLI_INFO) {
        retk_format_t format = RETK_FORMAT_UNKNOWN;
        retk_arch_t arch = RETK_ARCH_UNKNOWN;
        uint64_t entry = 0u;
        char sha[RETK_SHA256_HEX_SIZE];

        (void)retk_binary_format(binary, &format);
        (void)retk_binary_arch(binary, &arch);
        (void)retk_binary_entry(binary, &entry);
        (void)printf("path=%s\nformat=%s\narch=%s\nentry=0x%llx\n",
                     path, format_name(format), arch_name(arch),
                     (unsigned long long)entry);
        (void)printf("sections=%zu\nsymbols=%zu\nimports=%zu\nstrings=not-scanned\n",
                     retk_binary_section_count(binary),
                     retk_binary_symbol_count(binary),
                     retk_binary_import_count(binary));
        if (include_hash) {
            status = retk_binary_sha256(binary, sha, sizeof(sha));
            if (status == RETK_OK) {
                (void)printf("sha256=%s\n", sha);
            }
        }
        retk_binary_close(binary);
        return status == RETK_OK ? RETK_EXIT_OK : retk_cli_fail(command);
    }

    switch (kind) {
    case RETK_CLI_SECTIONS:
        count = retk_binary_section_count(binary);
        break;
    case RETK_CLI_SYMBOLS:
        count = retk_binary_symbol_count(binary);
        break;
    case RETK_CLI_IMPORTS:
        count = retk_binary_import_count(binary);
        break;
    case RETK_CLI_STRINGS:
        status = retk_binary_prepare_strings(binary);
        if (status != RETK_OK) {
            retk_binary_close(binary);
            return retk_cli_fail(command);
        }
        count = retk_binary_string_count(binary);
        break;
    default:
        break;
    }

    for (size_t index = 0u; index < count; ++index) {
        int matched = item_matches(binary, kind, index, filter, &status);

        if (status != RETK_OK) {
            retk_binary_close(binary);
            return retk_cli_fail(command);
        }
        if (!matched) {
            continue;
        }
        if (total >= page_offset && returned < limit) {
            status = print_item(binary, kind, index);
            if (status != RETK_OK) {
                retk_binary_close(binary);
                return retk_cli_fail(command);
            }
            returned++;
        }
        total++;
    }
    (void)printf("total=%zu returned=%zu next_offset=%zu truncated=%s\n",
                 total, returned,
                 page_offset > SIZE_MAX - returned
                     ? SIZE_MAX
                     : page_offset + returned,
                 page_offset < total && returned < total - page_offset
                     ? "true"
                     : "false");
    retk_binary_close(binary);
    return RETK_EXIT_OK;
}
