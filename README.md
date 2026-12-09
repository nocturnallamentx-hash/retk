# RETK

RETK is a C17 reverse-engineering toolkit for ELF and PE binaries. It parses
binaries without executing them, decodes instructions with Capstone, and
serves the results through a CLI, a static C library, and an MCP server.

Version 0.1.0, ABI 0.1.0.

## Capabilities

- ELF32/ELF64 and PE32/PE32+ loader: sections, segments, symbols, imports,
  exports, printable strings, SHA-256.
- Disassembly for x86, x86_64 and arm64 through Capstone.
- Analysis pipeline: function discovery, basic blocks, control-flow graph,
  cross-references, call graph, signatures and a bounded analysis agent.
- MCP server over stdio with eight tools.
- Reproducible source tarball; CPack DEB, RPM and TGZ output.
- Public C API with an explicit ABI version reported by `retk caps`.

## Status

| Component | State |
| --- | --- |
| ELF and PE loader | Implemented and tested |
| Disassembly | Implemented; requires Capstone at build time |
| Analysis agent | Implemented |
| MCP server | Implemented |
| C API | Frozen at ABI 0.1.0 |
| SQLite persistence | Not implemented; `retk project` returns `RETK_E_UNSUPPORTED` |
| Debugger | ptrace on Linux x86_64 only |
| Decompiler | Sidecar protocol only; no production backend bundled |
| TUI | Headless API only |
| JSONL agent protocol | Not implemented |
| Tests | 25 CTest cases |

`retk caps` reports the engines that are active in the current build. A
platform without a debugger backend reports `"debugger": false` rather than
exposing an interface that cannot run.

## Build

Requirements:

- CMake 3.20 or newer
- A C17 compiler
- pthreads
- Capstone 4 or 5, optional; enables disassembly

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DRETK_WERROR=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

The repository ships `debug`, `release` and `asan-ubsan` presets.

```bash
cmake --preset release
cmake --build --preset release
ctest --preset release
```

### Capstone

Capstone is located through pkg-config, `CMAKE_PREFIX_PATH`, or an explicit
prefix:

```bash
cmake -S . -B build -DCAPSTONE_ROOT=/opt/capstone
```

On Debian and Ubuntu, `sudo apt install libcapstone-dev` is enough. Without
Capstone the loader and analysis still build, and `retk caps` reports
`"disasm": false`.

### Termux

```bash
pkg install clang cmake ninja pkg-config capstone
bash scripts/termux-build.sh
```

The Android build uses the Termux clang and bionic libc. ptrace is not
available to apps under SELinux, so the debugger is disabled; the loader,
disassembly and analysis work.

## Usage

```bash
retk --version
retk caps
retk disasm ./binary --count 32
retk analyze ./binary --json report.json
retk project create ./analysis.db
```

## MCP server

RETK implements the Model Context Protocol over stdio. The server exposes
binary inspection and analysis as tools to any compatible client.

```bash
retk mcp serve
retk mcp install
retk mcp install --client opencode --json
retk mcp install --all --local
retk mcp status
```

The installer recognizes OpenCode, Codebuff, Claude Code, Cursor, Windsurf,
Gemini CLI, VS Code, Zed, Continue and Cline. It merges the `retk` entry into
the existing JSON, preserves unrelated keys, writes a `.retk.bak` backup and
refuses to overwrite a file that is not valid JSON.

Tools: `retk_capabilities`, `retk_info`, `retk_sections`, `retk_symbols`,
`retk_imports`, `retk_strings`, `retk_disasm`, `retk_analyze`.

## Installation and packaging

Ubuntu 24.04, Ubuntu 22.04 and Debian 12 install from the signed repository:

```bash
curl -fsSL https://nocturnallamentx-hash.github.io/retk/retk-archive-keyring.asc \
  | sudo gpg --dearmor -o /usr/share/keyrings/retk.gpg
echo "deb [signed-by=/usr/share/keyrings/retk.gpg] https://nocturnallamentx-hash.github.io/retk noble main" \
  | sudo tee /etc/apt/sources.list.d/retk.list
sudo apt update
sudo apt install retk
```

Use `jammy` or `bookworm` instead of `noble` on those releases.

Build from source and install into a prefix:

```bash
cmake --install build --prefix /usr/local
cmake --build build --target dist
cd build && cpack -G DEB && cpack -G RPM
```

The install tree contains `bin/retk`, `lib/libretk_core.a`,
`include/retk/`, `lib/pkgconfig/retk_core.pc` and `share/man/man1/retk.1`.

The `dist` target produces a source tarball with `retk-<version>/` as the
top-level directory. With GNU tar, entry order, mtime, owner and format are
fixed; repeated runs produce identical SHA-256 digests. Other tar
implementations still produce an archive, with a configure-time warning.

Distribution files are provided for Debian and Ubuntu, Arch and AUR, Termux,
Fedora and COPR, Alpine, Nix, FreeBSD and Homebrew. See
[`packaging/README.md`](packaging/README.md).

## Design rules

- Every public function returns `retk_status_t`; errors are values, not
  sentinel pointers.
- Handles are opaque; internal structures do not cross the API boundary.
- No mutable global state; the context owns all state.
- No `printf` in the core. Output goes through the log sink and the JSON
  writers.
- Every external input is bounded. Corrupt input is an error, never partial
  output.
- New dependencies require an ADR.

## Project layout

```text
include/retk/   public C API
src/core/       context, arena, errors, logging, JSON, capabilities
src/thread/     portable mutex, condition variable, threads
src/jobs/       queue, pool, cancellation, event bus
src/loader/     ELF and PE loader
src/persist/    SQLite project store (stub)
src/mcp/        MCP server and client installer
src/cli/        command-line front end
src/arch/       architecture descriptors
src/disasm/     Capstone backend and IR
src/analysis/   functions, CFG, xrefs, graphs
src/debug/      ptrace and Unicorn backends
src/decompiler/ sidecar client and supervisor
src/agent/      analysis agent
src/tui/        headless TUI core
src/plugins/    plugin host
cmake/          build helpers and warning configuration
```

## License

Apache-2.0. See [`LICENSE`](LICENSE).
