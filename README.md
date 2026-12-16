# RETK

RETK is a C17 reverse-engineering toolkit for ELF and PE binaries. It parses
binaries without executing them, decodes instructions with Capstone, and
serves the results through a CLI, a static C library, and an MCP server.

Version 0.2.0, ABI 0.1.0.

## Capabilities

- ELF32/ELF64 and PE32/PE32+ loader: sections, segments, symbols, imports,
  exports, printable strings, SHA-256.
- In-memory load through `retk_binary_open_memory()`: the identical parse
  over a borrowed buffer, for callers that already hold the bytes and for
  the fuzz targets.
- Disassembly for x86, x86_64, arm64, ARM32 and Thumb through Capstone.
- Optional Keystone assembler for x86, x86_64 and arm64; output is printed as
  bytes and does not patch the input file.
- Optional Unicorn emulator with bounded virtual memory, instruction count and
  execution timeout.
- Analysis pipeline: function discovery, basic blocks, control-flow graph,
  cross-references, call graph, signatures and a bounded analysis agent.
- Optional Ghidra headless exporter for pseudocode and function metadata.
- Optional RetDec JSONL sidecar for whole-file C pseudocode.
- Optional x64dbg `.dp32` / `.dp64` plugin. The `retkdisasm` command disassembles
  up to 4096 bytes from a selected range in a paused target.
- Optional Rizin/radare2 JSON importer; both tools remain separate processes
  and are not linked into `retk_core`.
- Optional external LIEF importer for ELF, PE, Mach-O and fat/universal images.
- Integration roadmap with exact file lists for Rizin/radare2, RetDec, LIEF
  and the optional decoder/emulation libraries.
- MCP server over stdio with eight tools.
- Reproducible source tarball; CPack DEB, RPM and TGZ output.
- Fuzz targets for the loader, the JSON parser and the disassembly
  pipeline: libFuzzer under `RETK_WITH_FUZZERS`, seed-corpus ctest entries
  in every other build.
- Public C API with an explicit ABI version reported by `retk caps`.
- Public disassembly API includes `retk_disasm_bytes_endian()` for raw ARM and
  ARM64 buffers whose byte order is known externally.

## Status

| Component | State |
| --- | --- |
| ELF and PE loader | Implemented; ELF ARM32 entry-state detection and ELF byte-order parsing added; MIPS/PPC remain unsupported |
| Disassembly | Implemented for little-endian x86/x86_64/arm64/ARM32/Thumb and big-endian ARM/ARM64 through Capstone; requires Capstone at build time |
| Analysis agent | Implemented |
| MCP server | Implemented |
| C API | Frozen at ABI 0.1.0 |
| SQLite persistence | Not implemented; `retk project` returns `RETK_E_UNSUPPORTED` |
| Debugger | ptrace on Linux x86_64 only |
| Emulator | Optional Unicorn backend; enabled with `RETK_WITH_UNICORN` |
| Assembler | Optional Keystone 0.9 API; enabled with `RETK_WITH_KEYSTONE` |
| x64dbg plugin | `.dp32` and `.dp64` built; loading in the debugger not verified here |
| Decompiler | JSONL sidecar protocol plus external RetDec adapter; no backend bundled in core |
| LIEF importer | External Python adapter; LIEF 1.0.0-d05b3499b verified against the Linux ELF build |
| Ghidra export | Optional headless JSON adapter in `scripts/ghidra/` |
| TUI | Headless API only |
| JSONL agent protocol | Not implemented |
| Fuzzing | libFuzzer targets for loader, JSON and disassembly (`RETK_WITH_FUZZERS`); seed-corpus ctest entries in every other build |
| Tests | 31 CTest cases |

`retk caps` reports the engines that are active in the current build. A
platform without a debugger backend reports `"debugger": false` rather than
exposing an interface that cannot run.

## Build

Requirements:

- CMake 3.20 or newer
- A C17 compiler
- pthreads
- Capstone 4 or 5, optional; enables disassembly
- Unicorn 2.x headers/runtime, optional; enables `retk emulate`
- Keystone 0.9 runtime, optional; enables `retk assemble`
- For the x64dbg plugin: Windows, a C++17 toolchain, Capstone, and the x64dbg SDK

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

### Keystone and Unicorn

Both engines are optional runtime libraries. Pass `KEYSTONE_ROOT` to the
directory containing `keystone.dll` or `libkeystone.so`; pass `UNICORN_ROOT` to
the prefix containing `include/unicorn/` and the Unicorn runtime library.

```bash
cmake -S . -B build -DRETK_WITH_KEYSTONE=ON -DKEYSTONE_ROOT=/opt/keystone \
  -DRETK_WITH_UNICORN=ON -DUNICORN_ROOT=/opt/unicorn
cmake --build build
retk caps
```

`retk assemble` converts instruction text into bytes. `retk emulate` executes
bytes in an isolated emulator with a maximum of 10 million instructions and an
optional timeout. Neither command writes to the input binary.

### Fuzzing

Three targets cover the input surfaces: `fuzz_loader` (ELF/PE parse plus
the bounded query API), `fuzz_json` (the MCP JSON parser, including the
serialize and re-parse round trip) and `fuzz_disasm` (decode, IR lowering
and formatting for every supported architecture in both byte orders).

```bash
CC=clang cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DRETK_WITH_FUZZERS=ON \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
cmake --build build-fuzz
./build-fuzz/tests/fuzz/fuzz_loader -max_total_time=60 \
  tests/fixtures/fuzz/loader
```

`RETK_WITH_FUZZERS` requires clang and stops at configure time with any
other compiler, rather than failing at link time. Without the option the
same sources build as seed tests — `fuzz_loader_seed`, `fuzz_json_seed`
and `fuzz_disasm_seed` — which run `tests/fixtures/fuzz/<target>/` through
`LLVMFuzzerTestOneInput` under ctest in every build, MSVC included. CI
runs the seed corpus under ASan/UBSan and gives each libFuzzer target a
60-second budget on push.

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
retk info ./binary
retk sections ./binary
retk symbols ./binary --limit 256
retk imports ./binary
retk strings ./binary --limit 256 --offset 256
retk disasm ./binary --va 0x1000 --count 32
retk assemble x86_64 0x1000 "mov eax, 42; add eax, 1"
retk emulate x86_64 0x1000 b82a00000083c001
retk entropy ./binary
retk analyze ./binary --va 0x1000 --count 512 --json report.json
retk xrefs ./binary --va 0x1000 --count 4096
```

The loader uses a read-only file mapping, leaves string extraction until a
string query is made, and skips executable segments in the default string
scan. CLI `info` leaves the string count uncomputed and calculates SHA-256
only with `--hash`; MCP `retk_info` accepts `include_hash` and
`include_strings`. Listing commands accept `--offset`, `--limit` and
`--filter` so large result sets can be paged.
`analyze` accepts `--va` and `--count` to select the disassembly range; when
`--va` is omitted, analysis starts at the binary's entry point.
`entropy` reports Shannon entropy per file-backed section as a packing/encryption
heuristic. `xrefs` builds static call, jump and memory references for a bounded
decoded range; use `--json` for the graph schema.

The normal Linux build produces the terminal executable `retk`. Windows adds
the `.exe` suffix through the native toolchain. The x64dbg plugin is a separate
Windows-only target, disabled by default, and does not change the Linux build.
The Unicorn and Keystone runtimes are optional external dependencies and are
loaded dynamically; Windows builds copy the selected DLL beside `retk.exe`.

To cross-compile Linux x86-64 from Windows with Zig, use
`cmake/toolchains/zig-linux-x86_64.cmake`, pass `RETK_ZIG_EXECUTABLE`,
`RETK_LLVM_AR` and `RETK_LLVM_RANLIB`, and point `CAPSTONE_ROOT` at an
x86-64 Linux Capstone install. The resulting executable is
`build/linux-x86_64/retk`. A native Linux build uses the regular CMake commands
above and the system Capstone package.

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

### Ghidra headless export

The optional Windows adapter exports Ghidra function metadata and pseudocode
to a SHA-256 validated JSON bundle. It can include a RETK static analysis
report and exact-address correlations when `-RetkExecutable` is supplied.

```powershell
$env:GHIDRA_INSTALL_DIR = 'C:\Tools\ghidra'
.\scripts\retk-ghidra.ps1 -Binary .\sample.exe `
  -OutputPath .\sample.analysis.json -RetkExecutable .\build\retk.exe
```

See [`scripts/ghidra/README.md`](scripts/ghidra/README.md) for limits and the
bundle schema. Ghidra and its required JDK are installed separately.

### Rizin and radare2 report import

The optional Python adapter invokes Rizin or radare2 as an external process and
exports JSON metadata, sections and symbols. It skips string loading by default;
`--include-strings` and `--analyze` opt into the larger scans.

```bash
python3 integrations/rizin_radare2/retk_external_import.py \
  --engine rizin --binary ./libunity.so --output ./libunity.rizin.json
```

Use `--engine radare2 --tool /path/to/radare2` for radare2. See
[`integrations/rizin_radare2/README.md`](integrations/rizin_radare2/README.md)
for timeouts, collection caps, and Windows commands.

### x64dbg plugin

Build the optional plugin with `-DRETK_WITH_X64DBG=ON`, `X64DBG_SDK_ROOT` and
`CAPSTONE_ROOT`. It builds `.dp32` for x32dbg or `.dp64` for x64dbg. See
[`integrations/x64dbg/README.md`](integrations/x64dbg/README.md) for commands,
installation and removal. This target only builds on Windows and is separate
from the Linux terminal executable.

See the adapter READMEs for the verified current state and the exact files
involved: [`integrations/x64dbg`](integrations/x64dbg/README.md),
[`integrations/rizin_radare2`](integrations/rizin_radare2/README.md),
[`integrations/retdec`](integrations/retdec/README.md) and
[`integrations/lief`](integrations/lief/README.md).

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
src/debug/      ptrace and legacy debugger interface
src/emulate/    optional Unicorn CPU emulation
src/assemble/   optional Keystone assembler
src/decompiler/ sidecar client and supervisor
src/agent/      analysis agent
src/tui/        headless TUI core
src/plugins/    plugin host
cmake/          build helpers and warning configuration
```

## License

Apache-2.0. See [`LICENSE`](LICENSE).
