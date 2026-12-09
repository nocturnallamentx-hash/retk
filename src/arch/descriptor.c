#include "internal/arch_internal.h"

#include <string.h>

static const retk_arch_descriptor_t *const descriptors[] = {
    &retk_arch_x86,
    &retk_arch_x86_64,
    &retk_arch_arm64,
    &retk_arch_arm,
    &retk_arch_thumb
};

retk_status_t retk_arch_id_from_public(retk_arch_t arch, retk_arch_id_t *out)
{
    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    switch (arch) {
    case RETK_ARCH_X86:
        *out = RETK_ARCH_ID_X86;
        return RETK_OK;
    case RETK_ARCH_X86_64:
        *out = RETK_ARCH_ID_X86_64;
        return RETK_OK;
    case RETK_ARCH_ARM64:
        *out = RETK_ARCH_ID_AARCH64;
        return RETK_OK;
    case RETK_ARCH_ARM:
        *out = RETK_ARCH_ID_ARM;
        return RETK_OK;
    case RETK_ARCH_THUMB:
        *out = RETK_ARCH_ID_THUMB;
        return RETK_OK;
    case RETK_ARCH_UNKNOWN:
    default:
        return RETK_E_ARCH;
    }
}

const retk_arch_descriptor_t *retk_arch_get(retk_arch_id_t id)
{
    switch (id) {
    case RETK_ARCH_ID_X86:
        return &retk_arch_x86;
    case RETK_ARCH_ID_X86_64:
        return &retk_arch_x86_64;
    case RETK_ARCH_ID_AARCH64:
        return &retk_arch_arm64;
    case RETK_ARCH_ID_ARM:
        return &retk_arch_arm;
    case RETK_ARCH_ID_THUMB:
        return &retk_arch_thumb;
    default:
        return NULL;
    }
}

const retk_arch_descriptor_t *retk_arch_lookup(const char *name)
{
    size_t i;

    if (name == NULL) {
        return NULL;
    }
    for (i = 0; i < sizeof(descriptors) / sizeof(descriptors[0]); ++i) {
        if (strcmp(descriptors[i]->name, name) == 0) {
            return descriptors[i];
        }
    }
    return NULL;
}

const retk_register_t *retk_arch_reg_by_name(const retk_arch_descriptor_t *arch,
                                             const char *name)
{
    size_t i;

    if (arch == NULL || arch->regs == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0; i < arch->reg_count; ++i) {
        if (strcmp(arch->regs[i].name, name) == 0) {
            return &arch->regs[i];
        }
    }
    return NULL;
}

const retk_register_t *retk_arch_reg_by_id(const retk_arch_descriptor_t *arch,
                                           uint16_t id)
{
    size_t i;

    if (arch == NULL || arch->regs == NULL || id == RETK_REG_INVALID) {
        return NULL;
    }
    for (i = 0; i < arch->reg_count; ++i) {
        if (arch->regs[i].id == id) {
            return &arch->regs[i];
        }
    }
    return NULL;
}

const char *retk_arch_capstone_arch(const retk_arch_descriptor_t *arch)
{
    return arch == NULL ? NULL : arch->capstone_arch;
}

const char *retk_arch_capstone_mode(const retk_arch_descriptor_t *arch)
{
    return arch == NULL ? NULL : arch->capstone_mode;
}
