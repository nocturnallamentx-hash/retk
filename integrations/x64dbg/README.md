# Plugin x64dbg do RETK

Esse é um alvo opcional e exclusivo do Windows. Ele não muda o CLI Linux, que continua sendo um executável de terminal chamado `retk`.

O plugin registra o comando `retkdisasm`. Com um alvo pausado, selecione bytes na janela Disassembly e execute o comando no console do x64dbg. O plugin lê até 4096 bytes pela API do debugger e imprime a desmontagem do RETK no log do x64dbg. Ele não altera a memória do processo.

## Dependências

- Windows e um gerador CMake com toolchain C/C++.
- Capstone instalado; informe o prefixo em `CAPSTONE_ROOT`.
- Um checkout ou pacote do SDK do x64dbg com `pluginsdk/bridgemain.h`, `pluginsdk/_plugins.h` e as bibliotecas de importação da arquitetura.
- `X64DBG_SDK_ROOT` deve apontar para a raiz que contém a pasta `pluginsdk`.

Builds confirmados com Capstone 5.0.6 e o SDK x64dbg do commit registrado em `commithash.txt`: `9c8ca1cae0b6d56cc44f31fddcb10e3b02ffbb87`. O SDK não é copiado para este repositório.

O plugin usa `DbgMemRead` e `GuiSelectionGet` do SDK do x64dbg. O modo x86/x64 é escolhido pela arquitetura do plugin compilado: gere o `.dp32` com `-A Win32` para x32dbg ou `.dp64` com `-A x64` para x64dbg.

## Compilação

Build 64-bit:

```powershell
cmake -S . -B build/x64dbg64 -G "Visual Studio 17 2022" -A x64 `
  -DRETK_WITH_X64DBG=ON `
  -DX64DBG_SDK_ROOT="C:/Tools/x64dbg" `
  -DCAPSTONE_ROOT="C:/Tools/capstone"
cmake --build build/x64dbg64 --config Release --target retk_x64dbg
```

Build 32-bit:

```powershell
cmake -S . -B build/x64dbg32 -G "Visual Studio 17 2022" -A Win32 `
  -DRETK_WITH_X64DBG=ON `
  -DX64DBG_SDK_ROOT="C:/Tools/x64dbg" `
  -DCAPSTONE_ROOT="C:/Tools/capstone"
cmake --build build/x64dbg32 --config Release --target retk_x64dbg
```

O artefato sai em `build/x64dbg64/integrations/x64dbg/Release/retk.dp64` ou `build/x64dbg32/integrations/x64dbg/Release/retk.dp32`. Copie o arquivo para a pasta `plugins` da instalação x64dbg correspondente. Para remover, feche o debugger e apague o plugin dessa pasta.

O projeto oficial documenta `pluginit`, `plugstop` e `plugsetup`, a leitura de memória com `DbgMemRead` e a extensão `.dp32`/`.dp64`: [plugins](https://help.x64dbg.com/en/latest/developers/plugins/), [DbgMemRead](https://help.x64dbg.com/en/latest/developers/functions/debug/DbgMemRead.html), [PluginTemplate](https://github.com/x64dbg/PluginTemplate).

Os alvos x86 e x64 foram compilados em Release nesta sessão. O carregamento do plugin numa sessão do x64dbg ainda não foi verificado.
