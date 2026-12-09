#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__);      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

static const char *const lane_files[] = {
    "src/arch/internal/arch_internal.h",
    "src/arch/descriptor.c",
    "src/arch/x86.c",
    "src/arch/x86_64.c",
    "src/arch/arm64.c",
    "src/arch/sleigh_import.c",
    "src/disasm/internal/disasm_internal.h",
    "src/disasm/internal/capstone_bridge_internal.h",
    "src/disasm/register.c",
    "src/disasm/engine.c",
    "src/disasm/capstone_backend.c",
    "src/disasm/ir_lower.c",
    "src/disasm/operand.c",
    "src/analysis/internal/analysis_internal.h",
    "src/analysis/graph_store.c",
    "src/analysis/function_detect.c",
    "src/analysis/basic_block.c",
    "src/analysis/cfg.c",
    "src/analysis/xref.c",
    "src/analysis/callgraph.c",
    "src/analysis/signature.c",
    "src/analysis/graph_export.c",
    "src/debug/internal/debug_internal.h",
    "src/debug/debugger.c",
    "src/debug/breakpoint.c",
    "src/debug/events.c",
    "src/debug/ptrace_backend.c",
    "src/debug/unicorn_backend.c",
    "src/decompiler/internal/decompiler_internal.h",
    "src/decompiler/internal/supervisor_internal.h",
    "src/decompiler/sidecar_client.c",
    "src/decompiler/ir_to_sidecar.c",
    "src/decompiler/pseudocode.c",
    "src/decompiler/stream.c",
    "src/decompiler/unix_transport.c",
    "src/decompiler/session.c",
    "src/decompiler/supervisor.c",
    "src/decompiler/sidecar_spawn.c",
    "src/decompiler/sidecar/retk_sidecar_mock.py",
    "src/agent/internal/agent_internal.h",
    "src/agent/budget.c",
    "src/agent/findings.c",
    "src/agent/planner.c",
    "src/agent/engine.c",
    "src/agent/report.c",
    "src/tui/internal/tui_internal.h",
    "src/tui/tui.c",
    "src/plugins/internal/plugin_internal.h",
    "src/plugins/abi_check.c",
    "src/plugins/loader.c",
    "src/plugins/host.c"
};

static const char *const public_headers[] = {
    "include/retk/retk.h", "include/retk/binary.h", "include/retk/disasm.h",
    "include/retk/error.h", "include/retk/event.h", "include/retk/job.h",
    "include/retk/log.h", "include/retk/project.h", "include/retk/status.h",
    "include/retk/types.h", "include/retk/version.h"
};

static const char *const forbidden[] = {
    "capstone", "unicorn", "ptrace", "ncurses"
};

static int scan_file(const char *path, const char *const *needles,
                     size_t needle_count, size_t *size_out)
{
    FILE *f = fopen(path, "rb");
    char buffer[4097];
    size_t total = 0;
    size_t read_count;

    if (f == NULL) {
        return 0;
    }
    while ((read_count = fread(buffer, 1, sizeof(buffer) - 1u, f)) > 0u) {
        size_t i;

        total += read_count;
        buffer[read_count] = '\0';
        for (i = 0; i < needle_count; ++i) {
            if (strstr(buffer, needles[i]) != NULL) {
                fclose(f);
                return -1;
            }
        }
    }
    fclose(f);
    if (size_out != NULL) {
        *size_out = total;
    }
    return 1;
}

int main(void)
{
    static const char *const placeholders[] = { "TODO", "FIXME" };
    const uint8_t fixture_expected[16] = {
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10,
        0x48, 0x89, 0x7d, 0xf8, 0x48, 0x89, 0x75, 0xf0
    };
    uint8_t fixture[16];
    uint32_t hash = 0x811c9dc5u;
    size_t i;
    size_t size = 0;
    FILE *f;

    for (i = 0; i < sizeof(lane_files) / sizeof(lane_files[0]); ++i) {
        int result = scan_file(lane_files[i], placeholders, 2u, &size);

        CHECK(result == 1);
        CHECK(size > 0u);
    }

    for (i = 0; i < sizeof(public_headers) / sizeof(public_headers[0]); ++i) {
        int result = scan_file(public_headers[i], forbidden, 4u, NULL);

        CHECK(result == 1);
    }

    f = fopen("tests/fixtures/disasm/prologue.bin", "rb");
    CHECK(f != NULL);
    CHECK(fread(fixture, 1, sizeof(fixture), f) == sizeof(fixture));
    fclose(f);
    for (i = 0; i < sizeof(fixture); ++i) {
        CHECK(fixture[i] == fixture_expected[i]);
        hash = (hash ^ (uint32_t)fixture[i]) * 0x01000193u;
    }
    CHECK(hash == 0xfe7101f7u);

    CHECK(scan_file("cmake/sources-lane-b.cmake", placeholders, 2u, &size) ==
          1);
    CHECK(size > 0u);
    CHECK(scan_file("tests/fixtures/elf/mini.elf", placeholders, 2u, &size) ==
          1);
    CHECK(size == 272u);

    puts("lane_b_inventory_test: ok");
    return 0;
}
