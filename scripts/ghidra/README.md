# Integração headless com Ghidra

O exportador usa o `analyzeHeadless` instalado pelo usuário e grava um bundle JSON com pseudocódigo, assinaturas, intervalos de endereço e metadados do binário. O projeto RETK não incorpora as dependências Java do Ghidra.

## Requisitos

- Ghidra instalado e disponível em `GHIDRA_INSTALL_DIR` ou passado com `-GhidraHome`.
- JDK requerido pela versão instalada do Ghidra.
- Python 3 disponível como `python` no `PATH`.
- Um executável RETK construído, somente se quiser anexar também o relatório da análise estática do RETK.

## Uso no Windows

```powershell
$env:GHIDRA_INSTALL_DIR = 'C:\Tools\ghidra'
.\scripts\retk-ghidra.ps1 -Binary .\sample.exe -OutputPath .\sample.analysis.json -RetkExecutable .\build\retk.exe
```

Sem `-RetkExecutable`, o bundle contém apenas a exportação do Ghidra.
Um `OutputPath` que já existe é preservado; use `-Force` para substituí-lo.

`-MaxFunctions`, `-MaxPseudocodeChars` e `-TimeoutSeconds` limitam o volume e o tempo de cada decompilação. O exportador limita o JSON total a 64 MiB, registra pseudocódigo truncado e marca no relatório quando a lista de funções ou o tamanho total impediram uma exportação completa. O hash SHA-256 e o tamanho do binário são calculados no script do Ghidra e conferidos novamente pelo empacotador antes de gravar o resultado final.

## Formato

O arquivo final usa `schema_version: retk.analysis.bundle.v1`. Ele preserva o relatório RETK em `retk`, a exportação original do Ghidra em `ghidra` e os pareamentos em `correlation.matches`. O pareamento usa somente endereços de entrada numericamente iguais; divergências de image base não são ajustadas automaticamente.

Cada função exportada inclui nome, assinatura, endereço de entrada, espaço de endereçamento, intervalos de corpo e estado da decompilação. Falhas e timeouts ficam explícitos em `decompile_status` e `decompile_error`; pseudocódigo truncado é identificado em `pseudocode_truncated`.

## Estado nesta entrega

O exportador ainda não implementa o servidor JSONL usado pelo sidecar nativo. O fluxo entregue é batch: importar no Ghidra, exportar o JSON e agrupar os resultados com a análise estática RETK. A execução exige uma instalação local do Ghidra.
