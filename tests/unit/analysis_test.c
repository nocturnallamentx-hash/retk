#include "../../src/disasm/internal/disasm_internal.h"

#include "analysis/internal/analysis_internal.h"

#include <stdio.h>
#include <string.h>

#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__);      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

static void plain(retk_insn_t *insn, uint64_t address, uint32_t size,
                  retk_opcode_t opcode)
{
    memset(insn, 0, sizeof(*insn));
    insn->address = address;
    insn->size = size;
    insn->opcode = opcode;
}

static void imm_operand(retk_insn_t *insn, int64_t value)
{
    insn->operands[0].kind = RETK_OPERAND_IMM;
    insn->operands[0].imm = value;
    insn->operand_count = 1u;
}

static void reg_operand(retk_insn_t *insn, uint8_t index, uint16_t id)
{
    insn->operands[index].kind = RETK_OPERAND_REG;
    insn->operands[index].reg_id = id;
    if (insn->operand_count <= index) {
        insn->operand_count = (uint8_t)(index + 1u);
    }
}

int main(void)
{
    retk_insn_t code[10];
    retk_analysis_t *a = NULL;
    char buffer[4096];
    size_t used = 0;
    size_t i;
    retk_status_t st;

    plain(&code[0], 0x1000u, 1u, RETK_OP_PUSH);
    reg_operand(&code[0], 0, 6u);
    plain(&code[1], 0x1001u, 3u, RETK_OP_MOV);
    reg_operand(&code[1], 0, 6u);
    reg_operand(&code[1], 1, 5u);
    plain(&code[2], 0x1004u, 5u, RETK_OP_CALL);
    imm_operand(&code[2], 0x1020);
    plain(&code[3], 0x1009u, 3u, RETK_OP_CMP);
    reg_operand(&code[3], 0, 1u);
    imm_operand(&code[3], 1);
    plain(&code[4], 0x100cu, 5u, RETK_OP_JCC);
    imm_operand(&code[4], 0x101b);
    plain(&code[5], 0x1011u, 5u, RETK_OP_MOV);
    code[5].operands[0].kind = RETK_OPERAND_MEM;
    code[5].operands[0].base_reg = 6u;
    code[5].operands[1].kind = RETK_OPERAND_IMM;
    code[5].operand_count = 2u;
    code[5].flags = RETK_INSN_FLAG_MEM_READ;
    plain(&code[6], 0x1016u, 5u, RETK_OP_JMP);
    imm_operand(&code[6], 0x101b);
    plain(&code[7], 0x101bu, 5u, RETK_OP_NOP);
    plain(&code[8], 0x1020u, 5u, RETK_OP_MOV);
    reg_operand(&code[8], 0, 1u);
    imm_operand(&code[8], 1);
    plain(&code[9], 0x1025u, 1u, RETK_OP_RET);

    CHECK(retk_analysis_create(NULL, 1u, 0u, &a) == RETK_E_INVALID_ARGUMENT);
    CHECK(a == NULL);
    CHECK(retk_analysis_create(code, 10u, 0x1000u, &a) == RETK_OK);
    CHECK(a != NULL);

    st = retk_analysis_detect_functions(a);
    CHECK(st == RETK_OK);
    CHECK(a->function_count == 2u);
    CHECK(a->functions[0].id == 1u);
    CHECK(a->functions[0].start == 0x1000u);
    CHECK(a->functions[0].end == 0x1020u);
    CHECK(a->functions[0].flags == (RETK_FUNC_FLAG_ENTRY |
                                    RETK_FUNC_FLAG_PROLOGUE));
    CHECK(a->functions[1].id == 2u);
    CHECK(a->functions[1].start == 0x1020u);
    CHECK(a->functions[1].end == 0x1026u);
    CHECK((a->functions[1].flags & RETK_FUNC_FLAG_CALL_TARGET) != 0u);

    /* Idempotent: a second pass must not duplicate or renumber anything. */
    CHECK(retk_analysis_detect_functions(a) == RETK_OK);
    CHECK(a->function_count == 2u);
    CHECK(a->functions[0].id == 1u && a->functions[1].id == 2u);

    st = retk_analysis_build_cfg(a);
    CHECK(st == RETK_OK);
    CHECK(a->block_count == 5u);
    for (i = 0; i < a->block_count; ++i) {
        CHECK(a->blocks[i].id == (retk_block_id_t)(i + 1u));
    }
    CHECK(a->blocks[0].start == 0x1000u && a->blocks[0].end == 0x1009u);
    CHECK(a->blocks[0].edge_count == 1u);
    CHECK(a->blocks[0].edges[0].kind == RETK_EDGE_FALLTHROUGH);
    CHECK(a->blocks[1].edge_count == 2u);
    CHECK(a->blocks[2].edge_count == 1u);
    CHECK(a->blocks[2].edges[0].kind == RETK_EDGE_JUMP);
    CHECK(a->blocks[2].edges[0].to == a->blocks[3].id);
    CHECK(a->blocks[4].edge_count == 1u);
    CHECK(a->blocks[4].edges[0].kind == RETK_EDGE_RETURN);
    CHECK(a->blocks[4].edges[0].to == RETK_BLOCK_ID_EXIT);

    st = retk_analysis_build_xrefs(a);
    CHECK(st == RETK_OK);
    CHECK(a->xref_count == 4u);
    {
        int call_found = 0;
        int read_found = 0;

        for (i = 0; i < a->xref_count; ++i) {
            if (a->xrefs[i].kind == RETK_XREF_CALL &&
                a->xrefs[i].from == 0x1004u &&
                a->xrefs[i].to == 0x1020u) {
                call_found = 1;
            }
            if (a->xrefs[i].kind == RETK_XREF_READ &&
                a->xrefs[i].from == 0x1011u && a->xrefs[i].reg_id == 6u) {
                read_found = 1;
            }
        }
        CHECK(call_found == 1);
        CHECK(read_found == 1);
    }
    CHECK(retk_analysis_build_xrefs(a) == RETK_OK);
    CHECK(a->xref_count == 4u);

    st = retk_analysis_export_dot(a, buffer, sizeof(buffer), &used);
    CHECK(st == RETK_OK);
    CHECK(used > 0u && used < sizeof(buffer));
    CHECK(strstr(buffer, "digraph retk {") != NULL);
    CHECK(strstr(buffer, "b5 -> exit [label=\"return\"]") != NULL);

    st = retk_analysis_export_json(a, buffer, sizeof(buffer), &used);
    CHECK(st == RETK_OK);
    CHECK(used > 0u && buffer[used - 1u] == '\n');
    CHECK(strstr(buffer, "\"functions\":[") != NULL);
    CHECK(strstr(buffer, "\"xrefs\":[") != NULL);
    CHECK(strstr(buffer, "\"kind\":\"call\"") != NULL);
    CHECK(retk_analysis_export_json(a, buffer, 16u, &used) ==
          RETK_E_OUT_OF_MEMORY);

    retk_analysis_destroy(a);
    retk_analysis_destroy(NULL);
    puts("analysis_test: ok");
    return 0;
}
