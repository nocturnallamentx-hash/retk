#include "agent/internal/agent_internal.h"

#include <stdio.h>
#include <string.h>

#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__);      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

static void set_insn(retk_insn_t *insn, uint64_t address, uint8_t size,
                     retk_opcode_t opcode, const uint8_t *raw, int64_t target)
{
    memset(insn, 0, sizeof(*insn));
    insn->address = address;
    insn->size = size;
    insn->opcode = opcode;
    memcpy(insn->raw, raw, size);
    if (target >= 0) {
        insn->operands[0].kind = RETK_OPERAND_IMM;
        insn->operands[0].imm = target;
        insn->operand_count = 1u;
    }
}

int main(void)
{
    const uint8_t raw_call[5] = { 0xe8, 0x10, 0x00, 0x00, 0x00 };
    const uint8_t raw_jcc[5] = { 0x0f, 0x84, 0x05, 0x00, 0x00 };
    const uint8_t raw_nop5[5] = { 0x90, 0x90, 0x90, 0x90, 0x90 };
    const uint8_t raw_nop6[6] = { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
    const uint8_t raw_ret[1] = { 0xc3 };
    retk_insn_t code[5];
    retk_budget_limits_t limits = { 1000u, 32u, 8u, 0u, 1u << 20 };
    retk_agent_engine_t *engine = NULL;
    char report[8192];
    size_t used = 0;
    size_t i;
    retk_status_t st;

    set_insn(&code[0], 0x1000u, 5u, RETK_OP_CALL, raw_call, 0x1015);
    set_insn(&code[1], 0x1005u, 5u, RETK_OP_JCC, raw_jcc, 0x100f);
    set_insn(&code[2], 0x100au, 5u, RETK_OP_NOP, raw_nop5, -1);
    set_insn(&code[3], 0x100fu, 6u, RETK_OP_NOP, raw_nop6, -1);
    set_insn(&code[4], 0x1015u, 1u, RETK_OP_RET, raw_ret, -1);

    CHECK(retk_agent_create(code, 5u, &limits, 1000u, &engine) == RETK_OK);
    CHECK(engine != NULL && engine->phase == RETK_PHASE_RECON);
    CHECK(strcmp(retk_agent_phase_name(RETK_PHASE_MAP), "mapping") == 0);
    CHECK(retk_agent_next_phase(RETK_PHASE_REPORT) == RETK_PHASE_DONE);

    CHECK(retk_agent_attach_pseudocode(engine, 0x1000u,
                                       "undefined8 f(void) { return 0; }",
                                       0.85, "ghidra-mock") == RETK_OK);
    CHECK(engine->finding_count == 1u);
    CHECK(engine->findings[0].id == 1u);
    CHECK(engine->findings[0].type == RETK_FINDING_PSEUDOCODE);
    CHECK(engine->findings[0].status == RETK_FINDING_CONFIRMED);

    st = retk_agent_run(engine, 1000u);
    CHECK(st == RETK_OK);
    CHECK(engine->phase == RETK_PHASE_DONE);
    CHECK(engine->report_ready == 1);
    CHECK(engine->finding_count >= 6u);
    CHECK(engine->budget.steps == 6u);
    for (i = 0; i < engine->finding_count; ++i) {
        const retk_finding_t *f = &engine->findings[i];

        CHECK(f->id == i + 1u);
        CHECK(f->confidence >= 0.0 && f->confidence <= 1.0);
        CHECK(f->summary[0] != '\0');
    }

    CHECK(retk_agent_report(engine, report, sizeof(report), &used) == RETK_OK);
    CHECK(used > 0u && report[used - 1u] == '\n');
    CHECK(strstr(report, "\"phase\":\"done\"") != NULL);
    CHECK(strstr(report, "\"type\":\"pseudocode\"") != NULL);
    CHECK(strstr(report, "\"type\":\"branch\"") != NULL);
    CHECK(strstr(report, "\"type\":\"pattern\"") != NULL);
    CHECK(strstr(report, "\"confidence\":") != NULL);
    CHECK(strstr(report, "\"evidence\":[\"entry-point\"]") != NULL);
    CHECK(strstr(report, "\"related_functions\":") != NULL);
    CHECK(strstr(report, "\"budget\":{\"steps\":6") != NULL);
    CHECK(retk_agent_report(engine, report, 16u, &used) ==
          RETK_E_OUT_OF_MEMORY);
    retk_agent_destroy(engine);

    /* Budget gating: one step is allowed, the rest is cancelled cleanly. */
    limits.max_steps = 1u;
    CHECK(retk_agent_create(code, 5u, &limits, 2000u, &engine) == RETK_OK);
    CHECK(retk_agent_run(engine, 2000u) == RETK_E_CANCELLED);
    CHECK(engine->phase != RETK_PHASE_DONE);
    CHECK(engine->report_ready == 0);
    CHECK(engine->budget.steps == 1u);
    retk_agent_destroy(engine);
    retk_agent_destroy(NULL);

    puts("agent_test: ok");
    return 0;
}
