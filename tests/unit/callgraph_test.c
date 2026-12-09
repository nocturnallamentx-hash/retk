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

static void call_at(retk_insn_t *insn, uint64_t address, uint64_t target)
{
    memset(insn, 0, sizeof(*insn));
    insn->address = address;
    insn->size = 5u;
    insn->opcode = RETK_OP_CALL;
    insn->operands[0].kind = RETK_OPERAND_IMM;
    insn->operands[0].imm = (int64_t)target;
    insn->operand_count = 1u;
}

static void ret_at(retk_insn_t *insn, uint64_t address)
{
    memset(insn, 0, sizeof(*insn));
    insn->address = address;
    insn->size = 1u;
    insn->opcode = RETK_OP_RET;
}

int main(void)
{
    retk_insn_t code[8];
    retk_analysis_t *a = NULL;
    char buffer[4096];
    size_t used = 0;
    size_t i;
    retk_status_t st;

    call_at(&code[0], 0x1000u, 0x1010u);
    call_at(&code[1], 0x1005u, 0x1030u);
    ret_at(&code[2], 0x100au);
    call_at(&code[3], 0x1010u, 0x1020u);
    ret_at(&code[4], 0x1015u);
    call_at(&code[5], 0x1020u, 0x1010u);
    ret_at(&code[6], 0x1025u);
    ret_at(&code[7], 0x1030u);

    CHECK(retk_analysis_create(code, 8u, 0x1000u, &a) == RETK_OK);
    st = retk_analysis_build_callgraph(a);
    CHECK(st == RETK_OK);
    CHECK(a->function_count == 4u);
    CHECK(a->functions[0].start == 0x1000u);
    CHECK(a->functions[1].start == 0x1010u);
    CHECK(a->functions[2].start == 0x1020u);
    CHECK(a->functions[3].start == 0x1030u);
    CHECK(a->call_count == 4u);

    for (i = 0; i < a->function_count; ++i) {
        CHECK((a->functions[i].flags & RETK_FUNC_FLAG_REACHABLE) != 0u);
    }
    CHECK((a->functions[1].flags & RETK_FUNC_FLAG_IN_CYCLE) != 0u);
    CHECK((a->functions[2].flags & RETK_FUNC_FLAG_IN_CYCLE) != 0u);
    CHECK((a->functions[0].flags & RETK_FUNC_FLAG_IN_CYCLE) == 0u);
    CHECK((a->functions[3].flags & RETK_FUNC_FLAG_IN_CYCLE) == 0u);

    CHECK(retk_analysis_build_callgraph(a) == RETK_OK);
    CHECK(a->call_count == 4u);

    st = retk_analysis_export_dot(a, buffer, sizeof(buffer), &used);
    CHECK(st == RETK_OK);
    CHECK(strstr(buffer, "f2 -> f3 [label=\"call@0x1010\"]") != NULL);
    st = retk_analysis_export_json(a, buffer, sizeof(buffer), &used);
    CHECK(st == RETK_OK);
    CHECK(strstr(buffer, "\"calls\":[") != NULL);
    CHECK(strstr(buffer, "\"site\":\"0x1020\"") != NULL);

    retk_analysis_destroy(a);
    puts("callgraph_test: ok");
    return 0;
}
