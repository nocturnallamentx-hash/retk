#include "../../src/arch/internal/arch_internal.h"

#include <stdio.h>
#include <string.h>

#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__);      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

int main(void)
{
    const retk_arch_descriptor_t *x64 = retk_arch_get(RETK_ARCH_ID_X86_64);
    const retk_arch_descriptor_t *x86 = retk_arch_get(RETK_ARCH_ID_X86);
    const retk_register_t *reg;

    CHECK(x64 != NULL);
    CHECK(strcmp(x64->name, "x86_64") == 0);
    CHECK(x64->word_bits == 64u);
    CHECK(x64->little_endian == 1);
    CHECK(strcmp(x64->ip_name, "rip") == 0);
    CHECK(strcmp(x64->sp_name, "rsp") == 0);
    CHECK(x64->reg_count > 48u);
    CHECK(x64->regs != NULL);
    CHECK(strcmp(retk_arch_capstone_arch(x64), "x86") == 0);
    CHECK(strcmp(retk_arch_capstone_mode(x64), "64") == 0);

    reg = retk_arch_reg_by_name(x64, "rax");
    CHECK(reg != NULL);
    CHECK(reg->id == RETK_REG_X86_RAX);
    reg = retk_arch_reg_by_name(x64, "eax");
    CHECK(reg != NULL);
    CHECK(reg->id == RETK_REG_X86_RAX);
    CHECK(retk_arch_reg_by_name(x64, "not_a_register") == NULL);
    CHECK(retk_arch_reg_by_id(x64, RETK_REG_X86_RBP) != NULL);
    CHECK(retk_arch_reg_by_id(x64, RETK_REG_INVALID) == NULL);

    CHECK(x64->cc != NULL);
    CHECK(x64->cc->gp_arg_count == 6u);
    CHECK(x64->cc->gp_args[0] == RETK_REG_X86_RDI);
    CHECK(x64->cc->gp_args[5] == RETK_REG_X86_R9);
    CHECK(x64->cc->return_gp == RETK_REG_X86_RAX);
    CHECK(x64->cc->stack_pointer == RETK_REG_X86_RSP);

    CHECK(x86 != NULL);
    CHECK(x86->word_bits == 32u);
    CHECK(strcmp(retk_arch_capstone_mode(x86), "32") == 0);
    CHECK(retk_arch_reg_by_name(x86, "ebp")->id == RETK_REG_X86_RBP);

    CHECK(retk_arch_lookup("x86_64") == x64);
    CHECK(retk_arch_lookup("x86") == x86);
    CHECK(retk_arch_lookup("aarch64") != NULL);
    CHECK(retk_arch_lookup(NULL) == NULL);
    CHECK(retk_arch_get((retk_arch_id_t)99) == NULL);
    CHECK(retk_arch_capstone_arch(NULL) == NULL);

    {
        const retk_arch_descriptor_t *a64 =
            retk_arch_get(RETK_ARCH_ID_AARCH64);
        const char *language = NULL;
        retk_arch_id_t id = RETK_ARCH_ID_COUNT;

        CHECK(retk_arch_id_from_public(RETK_ARCH_ARM64, &id) == RETK_OK);
        CHECK(id == RETK_ARCH_ID_AARCH64);
        CHECK(retk_arch_id_from_public(RETK_ARCH_UNKNOWN, &id) ==
              RETK_E_ARCH);
        CHECK(a64 != NULL);
        CHECK(strcmp(a64->name, "aarch64") == 0);
        CHECK(a64->word_bits == 64u);
        CHECK(a64->reg_count > 60u);
        CHECK(strcmp(retk_arch_capstone_arch(a64), "arm64") == 0);
        CHECK(retk_arch_reg_by_name(a64, "w0")->id == RETK_REG_ARM64_X0);
        CHECK(retk_arch_reg_by_name(a64, "sp")->id == RETK_REG_ARM64_SP);
        CHECK(retk_arch_reg_by_name(a64, "v0")->id == RETK_REG_ARM64_V0);
        CHECK(a64->cc != NULL && a64->cc->gp_arg_count == 8u);
        CHECK(a64->cc->gp_args[0] == RETK_REG_ARM64_X0);
        CHECK(a64->cc->gp_args[7] == RETK_REG_ARM64_X7);
        CHECK(a64->cc->frame_pointer == RETK_REG_ARM64_X29);

        CHECK(strcmp(retk_arch_sleigh_language(RETK_ARCH_ID_X86),
                     "x86:LE:32:default") == 0);
        CHECK(strcmp(retk_arch_sleigh_language(RETK_ARCH_ID_X86_64),
                     "x86:LE:64:default") == 0);
        CHECK(strcmp(retk_arch_sleigh_language(RETK_ARCH_ID_AARCH64),
                     "AARCH64:LE:64:v8A") == 0);
        CHECK(retk_arch_sleigh_language(RETK_ARCH_ID_COUNT) == NULL);
        CHECK(retk_arch_sleigh_language_for(a64, &language) == RETK_OK);
        CHECK(strcmp(language, "AARCH64:LE:64:v8A") == 0);
        CHECK(retk_arch_sleigh_language_for(NULL, &language) ==
              RETK_E_INVALID_ARGUMENT);
        CHECK(retk_arch_sleigh_language_for(a64, NULL) ==
              RETK_E_INVALID_ARGUMENT);
    }

    puts("arch_test: ok");
    return 0;
}
