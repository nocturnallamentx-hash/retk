#include <string.h>

#include "internal/arch_internal.h"

/*
 * ADR-0015 §4.4: the sidecar selects the SLEIGH language by name. The core
 * never parses .slaspec/.sla files and never links against Ghidra.
 */
const char *retk_arch_sleigh_language(retk_arch_id_t id)
{
    switch (id) {
    case RETK_ARCH_ID_X86:
        return "x86:LE:32:default";
    case RETK_ARCH_ID_X86_64:
        return "x86:LE:64:default";
    case RETK_ARCH_ID_AARCH64:
        return "AARCH64:LE:64:v8A";
    default:
        return NULL;
    }
}

retk_status_t retk_arch_sleigh_language_for(const retk_arch_descriptor_t *arch,
                                            const char **out)
{
    const char *language;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (arch == NULL || arch->name == NULL || !arch->little_endian) {
        return RETK_E_INVALID_ARGUMENT;
    }

    if (strcmp(arch->name, "x86") == 0 && arch->word_bits == 32u) {
        language = retk_arch_sleigh_language(RETK_ARCH_ID_X86);
    } else if (strcmp(arch->name, "x86_64") == 0 && arch->word_bits == 64u) {
        language = retk_arch_sleigh_language(RETK_ARCH_ID_X86_64);
    } else if (strcmp(arch->name, "aarch64") == 0 && arch->word_bits == 64u) {
        language = retk_arch_sleigh_language(RETK_ARCH_ID_AARCH64);
    } else {
        return RETK_E_UNSUPPORTED;
    }

    if (language == NULL) {
        return RETK_E_UNSUPPORTED;
    }
    *out = language;
    return RETK_OK;
}
