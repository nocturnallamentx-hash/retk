#include "../../src/disasm/internal/disasm_internal.h"

#include <stdio.h>
#include <string.h>

/* Registered hash of tests/fixtures/disasm/prologue.bin (16 bytes). */
#define PROLOGUE_FNV1A 0xFE7101F7u

#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__);      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

static uint32_t fnv1a(const uint8_t *data, size_t len)
{
    uint32_t hash = 0x811c9dc5u;
    size_t i;

    for (i = 0; i < len; ++i) {
        hash = (hash ^ (uint32_t)data[i]) * 0x01000193u;
    }
    return hash;
}

static int load_fixture(uint8_t *buf, size_t len)
{
    static const char *const paths[] = {
        "tests/fixtures/disasm/prologue.bin",
        "../../tests/fixtures/disasm/prologue.bin"
    };
    size_t i;

    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        FILE *file = fopen(paths[i], "rb");
        size_t read_count;

        if (file == NULL) {
            continue;
        }
        read_count = fread(buf, 1, len, file);
        fclose(file);
        return read_count == len;
    }
    return 0;
}

int main(void)
{
    const retk_arch_descriptor_t *x64 = retk_arch_get(RETK_ARCH_ID_X86_64);
    const retk_arch_descriptor_t *x86 = retk_arch_get(RETK_ARCH_ID_X86);
    const retk_arch_descriptor_t *arm = retk_arch_get(RETK_ARCH_ID_ARM);
    const retk_arch_descriptor_t *arm64 = retk_arch_get(RETK_ARCH_ID_AARCH64);
    retk_arch_descriptor_t arm_be;
    uint8_t code[16];
    uint8_t bad[2] = { 0x06, 0x06 };
    uint8_t x86_code[3] = { 0x55, 0x89, 0xe5 };
    uint8_t arm_be_code[4] = { 0xe3, 0xa0, 0x00, 0x01 };
    uint8_t arm64_add_code[4] = { 0x00, 0x04, 0x00, 0x91 };
    retk_insn_t *insns = NULL;
    retk_context_t *ctx = NULL;
    retk_config_t config;
    size_t count = 0;
    uint64_t error_va = 0;
    retk_status_t status;
    const uint64_t addresses[5] = {
        0x1000u, 0x1001u, 0x1004u, 0x1008u, 0x100cu
    };
    const retk_opcode_t opcodes[5] = {
        RETK_OP_PUSH, RETK_OP_MOV, RETK_OP_SUB, RETK_OP_MOV, RETK_OP_MOV
    };
    size_t i;

    CHECK(x64 != NULL);
    CHECK(x86 != NULL);
    CHECK(arm != NULL);
    CHECK(arm64 != NULL);
    CHECK(load_fixture(code, sizeof(code)) == 1);
    CHECK(fnv1a(code, sizeof(code)) == PROLOGUE_FNV1A);

    status = retk_disasm_buffer(x64, code, sizeof(code), 0x1000u,
                                RETK_DISASM_FLAG_NONE, &insns, &count,
                                &error_va);
    CHECK(status == RETK_OK);
    CHECK(count == 5u);
    for (i = 0; i < count; ++i) {
        CHECK(insns[i].address == addresses[i]);
        CHECK(insns[i].opcode == opcodes[i]);
        CHECK(insns[i].size > 0u && insns[i].size <= sizeof(insns[i].raw));
    }

    CHECK(insns[0].operand_count >= 1u);
    CHECK(insns[0].operands[0].kind == RETK_OPERAND_REG);
    CHECK(insns[0].operands[0].reg_id == RETK_REG_X86_RBP);

    CHECK(insns[2].operand_count >= 2u);
    CHECK(insns[2].operands[0].kind == RETK_OPERAND_REG);
    CHECK(insns[2].operands[0].reg_id == RETK_REG_X86_RSP);
    CHECK(insns[2].operands[1].kind == RETK_OPERAND_IMM);
    CHECK(insns[2].operands[1].imm == 0x10);

    CHECK(insns[3].operand_count >= 2u);
    CHECK(insns[3].operands[0].kind == RETK_OPERAND_MEM);
    CHECK(insns[3].operands[0].base_reg == RETK_REG_X86_RBP);
    CHECK(insns[3].operands[0].disp == -8);
    CHECK((insns[3].flags & RETK_INSN_FLAG_MEM_READ) != 0u);
    CHECK((insns[3].flags & RETK_INSN_FLAG_MEM_WRITE) != 0u);
    CHECK(insns[3].operands[1].kind == RETK_OPERAND_REG);
    CHECK(insns[3].operands[1].reg_id == RETK_REG_X86_RDI);

    retk_disasm_free(insns, count);
    insns = NULL;
    count = 0;

    /* Strict mode: bad byte is an error carrying its address, no partial IR. */
    status = retk_disasm_buffer(x64, bad, sizeof(bad), 0x2000u,
                                RETK_DISASM_FLAG_NONE, &insns, &count,
                                &error_va);
    CHECK(status == RETK_E_FORMAT);
    CHECK(error_va == 0x2000u);
    CHECK(insns == NULL);
    CHECK(count == 0u);

    /* Lenient mode: one invalid byte becomes one 1-byte OTHER instruction. */
    status = retk_disasm_buffer(x64, bad, sizeof(bad), 0x2000u,
                                RETK_DISASM_FLAG_SKIP_INVALID, &insns, &count,
                                &error_va);
    CHECK(status == RETK_OK);
    CHECK(count == 2u);
    CHECK(insns[0].address == 0x2000u);
    CHECK(insns[1].address == 0x2001u);
    CHECK(insns[0].opcode == RETK_OP_OTHER);
    CHECK(insns[1].opcode == RETK_OP_OTHER);
    CHECK((insns[0].flags & RETK_INSN_FLAG_INVALID) != 0u);
    CHECK(insns[0].size == 1u && insns[0].raw[0] == 0x06);
    retk_disasm_free(insns, count);
    insns = NULL;
    count = 0;

    status = retk_disasm_buffer(x86, x86_code, sizeof(x86_code), 0x400000u,
                                RETK_DISASM_FLAG_NONE, &insns, &count,
                                &error_va);
    CHECK(status == RETK_OK);
    CHECK(count == 2u);
    CHECK(insns[0].opcode == RETK_OP_PUSH);
    CHECK(insns[0].operands[0].reg_id == RETK_REG_X86_RBP);
    CHECK(insns[1].opcode == RETK_OP_MOV);
    CHECK(insns[1].operands[1].reg_id == RETK_REG_X86_RSP);
    retk_disasm_free(insns, count);

    arm_be = *arm;
    arm_be.little_endian = 0;
    status = retk_disasm_buffer(&arm_be, arm_be_code, sizeof(arm_be_code),
                                0x1000u, RETK_DISASM_FLAG_NONE, &insns,
                                &count, &error_va);
    CHECK(status == RETK_OK);
    CHECK(count == 1u);
    CHECK(insns[0].opcode == RETK_OP_MOV);
    CHECK(insns[0].operands[0].reg_id == RETK_REG_ARM_R0);
    CHECK(insns[0].operands[1].imm == 1);
    retk_disasm_free(insns, count);

    status = retk_disasm_buffer(arm64, arm64_add_code,
                                sizeof(arm64_add_code), 0x2000u,
                                RETK_DISASM_FLAG_NONE, &insns, &count,
                                &error_va);
    CHECK(status == RETK_OK);
    CHECK(count == 1u);
    CHECK(insns[0].opcode == RETK_OP_ADD);
    retk_disasm_free(insns, count);

    status = retk_disasm_buffer(x64, code, sizeof(code), 0u,
                                RETK_DISASM_FLAG_NONE, NULL, &count, NULL);
    CHECK(status == RETK_E_INVALID_ARGUMENT);
    status = retk_disasm_buffer(NULL, code, sizeof(code), 0u,
                                RETK_DISASM_FLAG_NONE, &insns, &count, NULL);
    CHECK(status == RETK_E_ARCH);
    CHECK(insns == NULL && count == 0u);

    memset(&config, 0, sizeof(config));
    config.struct_size = sizeof(config);
    CHECK(retk_initialize(&config, &ctx) == RETK_OK);
    status = retk_disasm_bytes_endian(
        ctx, RETK_ARCH_ARM, RETK_ENDIAN_BIG, arm_be_code,
        sizeof(arm_be_code), 0x1000u, 1u, &insns, &count);
    CHECK(status == RETK_OK);
    CHECK(count == 1u);
    CHECK(insns[0].opcode == RETK_OP_MOV);
    retk_disasm_free(insns, count);
    retk_shutdown(ctx);

    puts("disasm_capstone_test: ok");
    return 0;
}
