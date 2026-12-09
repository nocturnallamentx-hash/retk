# RETK — Reverse Engineering Toolkit

Infraestrutura modular de engenharia reversa em C17, Linux-first, com API C,
CLI, TUI e protocolo JSONL para agentes. Especificação em
[`RETK_documentacao_completa.txt`](RETK_documentacao_completa.txt), decisões em
[`docs/adr/`](docs/adr/).

## Estado atual — M1 fechado, M2 em andamento

| Área | Estado |
|---|---|
| Build (CMake + Ninja) | verde com `-Wall -Wextra -Wpedantic -Werror` |
| Contexto, status, erros, arena, log | implementado |
| Event bus e pool de jobs (cancelamento cooperativo) | implementado |
| JSON writer | implementado |
| API pública C (`include/retk/`) | congelada em `abi-v0.1.0` |
| Loader ELF32/ELF64 e PE32/PE32+ (seções, símbolos, imports, strings, SHA-256) | implementado no M1 |
| Disassembly com Capstone (IR próprio) | implementado no M1 |
| `retk analyze` (funções, CFG, xref, agente) | pipeline ligado; persistência no M2/M5 |
| Persistência SQLite | M5 — falha fechada com `RETK_E_UNSUPPORTED` |
| Release (install, dist reprodutível, CPack) | Fase 10 fechada |
| Testes | ctest 23/23 (8 da Fatia A + 15 da Fatia B) |

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DRETK_WERROR=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Presets prontos:

```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

Requisitos: CMake 3.20+, compilador C17, pthreads (Linux/macOS). Sanitizers:
preset `asan-ubsan`.

Instalação e release:

```bash
cmake --install build --prefix /usr/local        # retk, libretk_core, headers
cmake --build build --target dist                # tarball de fontes
cpack --config build/CPackSourceConfig.cmake -G TGZ
```

Com GNU tar o alvo `dist` fixa ordenação, mtime, owner e formato — duas
gerações dão o mesmo SHA-256. Em host com bsdtar (Windows) o tarball sai,
mas sem garantia de reprodutibilidade, com aviso no configure.

Capstone (opcional, habilita o backend de disassembly) é detectado por
pkg-config, `CMAKE_PREFIX_PATH` ou `CAPSTONE_ROOT`:

```bash
cmake -S . -B build -DCAPSTONE_ROOT=/caminho/para/prefixo
```

No Linux, `apt install libcapstone-dev` basta. No host Windows deste
projeto a 5.0.6 foi compilada estaticamente em `build/deps/capstone`
(ver handoff). Sem a lib, `retk caps` reporta `"disasm": false`.

Para alvo Linux ARM64 (Debian 12/Ubuntu 24.04), o pacote da distro
(libcapstone-dev 4.0.2) foi verificado por compilação cruzada: o core, o
loader e o disassembly compilam com `-Werror` e linkam contra a lib
aarch64. Instalação no alvo:

```bash
sudo dpkg -i libcapstone4_4.0.2-5_arm64.deb libcapstone-dev_4.0.2-5_arm64.deb
```

### Termux (Android aarch64)

O build é suportado no Termux com o clang da própria distro. Um script
cuida dos pacotes e do build:

```bash
bash scripts/termux-build.sh
```

Equivalente manual:

```bash
pkg install clang cmake ninja pkg-config capstone
cmake -S . -B build/termux -G Ninja -DCMAKE_BUILD_TYPE=Release -DRETK_WERROR=ON
cmake --build build/termux
ctest --test-dir build/termux --output-on-failure
```

Limites no Android: o backend ptrace do debugger fica desligado (o kernel
expõe registradores por `PTRACE_GETREGSET` e o SELinux bloqueia ptrace de
app), e o Unicorn não está empacotado — `retk caps` reporta
`"debugger": false`. Loader, disassembly e `retk analyze` funcionam.

## Uso

```bash
retk --version
retk caps
retk disasm ./binario --count 32
retk analyze ./binario [--json relatorio.json]
retk project create ./analise.db
```

`retk caps` é o contrato de descoberta: informa ABI, arquiteturas, formatos e
quais motores estão realmente ligados neste build.

## MCP (agentes de IA)

O RETK fala o Model Context Protocol por stdio. O servidor expõe loader,
disassembly, símbolos, imports, strings e o agente de análise como ferramentas
para qualquer cliente compatível.

```bash
retk mcp serve                                # JSON-RPC 2.0 em stdin/stdout
retk mcp install                              # detecta e configura os clientes presentes
retk mcp install --client opencode --json     # um cliente só, saída para máquina
retk mcp install --all --local                # todos, escopo de projeto
retk mcp status                               # tabela de detecção/instalação
```

Clientes reconhecidos: OpenCode (`~/.config/opencode/opencode.json`),
Codebuff (`.agents/mcp.json`), Claude Code (`.claude.json` / `.mcp.json`),
Cursor, Windsurf, Gemini CLI, VS Code, Zed, Continue e Cline. A instalação
faz merge no JSON existente, grava backup `.retk.bak` e nunca sobrescreve
configuração que não seja JSON válido.

Ferramentas expostas: `retk_capabilities`, `retk_info`, `retk_sections`,
`retk_symbols`, `retk_imports`, `retk_strings`, `retk_disasm` e
`retk_analyze`.

## Distribuição

O kit completo está em [`packaging/README.md`](packaging/README.md). Ele cobre
os canais e traz os arquivos prontos:

| Canal | Arquivo | Comando do usuário final |
|---|---|---|
| Debian/Ubuntu | `debian/` | `apt install retk` (PPA ou archive) |
| Arch/AUR | `packaging/arch/PKGBUILD` | `yay -S retk` |
| Termux | `packaging/termux/build.sh` | `pkg install retk` |
| Fedora/COPR | `packaging/fedora/retk.spec` | `dnf install retk` |
| Alpine | `packaging/alpine/APKBUILD` | `apk add retk` |
| Nix | `packaging/nix/default.nix` | `nix-build` / nixpkgs |
| FreeBSD | `packaging/freebsd/` | `pkg install retk` |
| macOS | `packaging/homebrew/retk.rb` | `brew install retk` |

Localmente, sem distro:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
cmake --build build --target dist     # tarball de fonte
cd build && cpack -G DEB && cpack -G RPM
```

## Layout

```text
include/retk/     contrato público (Fatia A)
src/core/         contexto, arena, erro, log, JSON, registry de backend
src/thread/       mutex, condição e threads portáveis
src/jobs/         fila, pool, cancelamento, event bus
src/loader/       loader de binários (M1)
src/persist/      projeto SQLite (M5)
src/mcp/          servidor MCP e instalação em clientes de IA
src/cli/          CLI
src/arch/         descritores de arquitetura (Fatia B)
src/disasm/       backend de disassembly e IR (Fatia B)
src/analysis/     funções, CFG, xref, grafos (Fatia B)
src/debug/        ptrace + Unicorn (Fatia B)
src/decompiler/   sidecar (Fatia B)
src/agent/        investigação autônoma (Fatia B)
src/tui/          ncursesw (Fatia B)
src/plugins/      host de plugins (Fatia B)
cmake/            warnings, presets e lista de fontes da Fatia B
```

Divisão de trabalho, donos de arquivo e regras de integração:
[`docs/DIVISAO_TRABALHO.md`](docs/DIVISAO_TRABALHO.md).

## Contrato

- Toda função pública retorna `retk_status_t`; erro nunca vira sentinela.
- Handles são opacos; structs internas não cruzam a API.
- Nenhum estado global mutável; o contexto é a raiz.
- Nenhum `printf` no core; saída pelo log sink e pelos writers.
- Limites em toda entrada externa; dado corrompido é erro, não saída parcial.
- Dependência nova só com ADR.

## Licença

Apache-2.0. Ver [`LICENSE`](LICENSE).
