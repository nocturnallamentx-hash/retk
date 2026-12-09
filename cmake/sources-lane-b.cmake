# SPDX-License-Identifier: Apache-2.0
#
# Owner: Lane B (hy4).
#
# Append engine sources here; CMakeLists.txt consumes this list. Keeping the
# list in a Lane B file means new sources never require touching a Lane A file.

set(RETK_LANE_B_SOURCES
    src/arch/descriptor.c
    src/arch/x86.c
    src/arch/x86_64.c
    src/arch/arm32.c
    src/arch/arm64.c
    src/arch/sleigh_import.c
    src/disasm/register.c
    src/analysis/graph_store.c
    src/analysis/function_detect.c
    src/analysis/basic_block.c
    src/analysis/cfg.c
    src/analysis/xref.c
    src/analysis/callgraph.c
    src/analysis/signature.c
    src/analysis/graph_export.c
    src/decompiler/sidecar_client.c
    src/decompiler/ir_to_sidecar.c
    src/decompiler/pseudocode.c
    src/decompiler/stream.c
    src/decompiler/unix_transport.c
    src/decompiler/session.c
    src/decompiler/supervisor.c
    src/decompiler/sidecar_spawn.c
    src/agent/budget.c
    src/agent/findings.c
    src/agent/planner.c
    src/agent/engine.c
    src/agent/report.c
    src/agent/analyze_api.c
    src/tui/tui.c
    src/plugins/abi_check.c
    src/plugins/loader.c
    src/plugins/host.c
    src/debug/debugger.c
    src/debug/breakpoint.c
    src/debug/events.c
    src/debug/ptrace_backend.c
    src/debug/unicorn_backend.c
)

if(RETK_HAVE_CAPSTONE)
    list(APPEND RETK_LANE_B_SOURCES
        src/disasm/engine.c
        src/disasm/capstone_backend.c
        src/disasm/ir_lower.c
        src/disasm/operand.c
    )
endif()
