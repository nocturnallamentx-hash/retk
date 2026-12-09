# Importação de análise de Rizin e radare2

O adaptador chama os executáveis externos e grava um bundle JSON sem carregar `librz` ou `libr` dentro do `retk_core`. O build padrão do RETK continua sendo o CLI de terminal; essa integração é um script Python opcional.

## Requisitos

- Python 3.8 ou mais recente.
- Rizin ou radare2 disponível no `PATH`, ou informado com `--tool`.
- Espaço para um relatório JSON no diretório escolhido.

Versões observadas no ambiente usado para desenvolver o adaptador:

- Rizin 0.9.1, commit `c3a90e9226d977f58f4e9c75f78fa6b07afe13c7`.
- radare2 6.2.6, commit `06a7c9d35468676cc3fe6ea299885cf53aa8ad9b`.

O importador usa `ij`, `iSj` e `isj` nos dois programas. Funções são consultadas somente com `--analyze`. A busca de strings, que pode produzir muitos dados, é consultada somente com `--include-strings`. Por padrão, o adaptador passa `-z` para impedir a carga antecipada de strings.

## Rizin

Linux/macOS:

```sh
python3 integrations/rizin_radare2/retk_external_import.py \
  --engine rizin \
  --binary ./libunity.so \
  --output ./libunity.rizin.json
```

Windows com caminho explícito:

```powershell
python integrations/rizin_radare2/retk_external_import.py `
  --engine rizin `
  --tool C:/Tools/Rizin/bin/rizin.exe `
  --binary .\sample.exe `
  --output .\sample.rizin.json
```

## radare2

```sh
python3 integrations/rizin_radare2/retk_external_import.py \
  --engine radare2 \
  --tool /opt/radare2/bin/radare2 \
  --binary ./libunity.so \
  --output ./libunity.radare2.json
```

## Opções e limites

- `--analyze` inclui funções descobertas pelo comando `aa;aflj` e pode levar mais tempo.
- `--include-strings` habilita a varredura de strings da ferramenta externa.
- `--max-items` limita cada coleção exportada; o padrão é 100000 e o máximo é 1000000.
- Cada resposta JSON é limitada a 64 MiB e cada comando tem timeout padrão de 120 segundos.
- Um arquivo de saída existente é preservado; `--force` permite substituí-lo.
- O bundle registra SHA-256 e tamanho do binário, versão/commit da ferramenta, valores normalizados e os objetos JSON originais.
- Este adaptador importa relatórios; ele não modifica o binário e não envia dados a serviços externos.

Os comandos JSON e os formatos de seção/símbolo foram observados nas versões indicadas acima. Outros releases podem alterar campos; o objeto `raw` preserva a resposta original para que diferenças não desapareçam.
