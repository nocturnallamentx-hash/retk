# RetDec sidecar

Este adaptador implementa o protocolo JSONL v1 usado pelo cliente de
decompiler do RETK. Ele mantém o RetDec como processo separado e não liga a
biblioteca C++ do RetDec ao `retk_core`.

## Uso

    python3 integrations/retdec/retk_retdec_sidecar.py \
      --socket /tmp/retk-retdec.sock \
      --retdec /opt/retdec/bin/retdec-decompiler

O processo aceita `session.open`, `capabilities`, `decompile.function`,
`cancel` e `session.close`. O campo `binary` da chamada
`decompile.function` precisa ser um caminho local para o arquivo. Os campos
`binary` e `address` são validados e preservados no resultado.

Também é aceito o campo opcional `range`, por exemplo:

    {"start":"0x401200","end":"0x401350"}

Quando presente, o adaptador chama `--select-ranges 0x401200-0x401350` e
retorna `engine: retdec-range` junto com o intervalo. O tamanho máximo aceito
é 256 MiB e `end` precisa ser maior que `start`.

## Limite atual

O cliente C do RETK agora possui as variantes internas
`retk_sidecar_decompile_range()`, `retk_sidecar_session_decompile_range()` e
`retk_supervisor_decompile_range()`. Elas encaminham o intervalo como
`range.start`/`range.end` no mesmo pedido JSONL; a chamada antiga continua
usando o arquivo inteiro e retorna `engine: retdec-whole-file`, `name: ""` e
confiança `0.25`.

O adaptador usa a forma documentada `-o FILE`, `--cleanup` e `-s`, executa com
`subprocess.run` sem shell, aplica timeout padrão de 300 segundos e limita o
resultado a 1 MiB, compatível com o limite de pseudocódigo do cliente nativo. A saída de RetDec é UTF-8 com substituição de bytes
inválidos.

Referências oficiais: [saídas do decompiler](https://github.com/avast/retdec/wiki/Decompiler-outputs),
[opções e código do retdec-decompiler](https://github.com/avast/retdec/blob/master/src/retdec-decompiler/retdec-decompiler.cpp)
e [repositório RetDec](https://github.com/avast/retdec).

O executável RetDec não está instalado nesta sessão. O adaptador foi escrito
contra as opções documentadas, mas a execução com uma versão específica do
RetDec ainda precisa ser medida no ambiente que fornecer o binário.
