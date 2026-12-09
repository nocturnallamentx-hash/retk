# Importador LIEF do RETK

Este adaptador usa o módulo Python oficial do LIEF fora do `retk_core` e
grava o mesmo bundle `retk.external-analysis.bundle.v1` usado pelo importador
Rizin/radare2. A ponte não modifica o binário.

## Uso

Instale a dependência fixada para reproduzir o adaptador:

```sh
python3 -m pip install -r integrations/lief/requirements.txt
```

```sh
python3 integrations/lief/retk_lief_import.py \
  --binary ./sample.bin \
  --output ./sample.lief.json
```

Para coleções potencialmente grandes, habilite explicitamente:

```sh
python3 integrations/lief/retk_lief_import.py \
  --binary ./libunity.so \
  --output ./libunity.lief.json \
  --include-functions \
  --include-strings \
  --max-items 100000
```

O resultado preserva imagens múltiplas de fat/universal em `external_analysis.images`.
Cada imagem exporta formato, arquitetura, endianidade, entrypoint, imagebase,
seções, símbolos, exports e imports. Strings e funções são opcionais para
evitar trabalho eager no caminho padrão.

## Estado local

O módulo `lief` foi instalado no Python `C:\Python315\python.exe` com
`python -m pip install --upgrade lief`. A versão observada foi
`1.0.0-d05b3499b`. O parser foi executado contra o ELF
`build/linux-x86_64/retk` e gerou um bundle com exit code `0`; o relatório
registrou formato `ELF`, arquitetura `x86_64`, endianidade `little` e tamanhos
de seção. A mesma execução foi repetida contra o PE
`build/cmake/retk.exe`, também com exit code `0`; ela encontrou 148 imports e
2 funções com `--max-items 64`.

Enums do LIEF são normalizados para nomes estáveis no bundle (`PE`, `ELF`,
`x86_64`), e as características numéricas das seções PE entram em `flags`
quando a API da versão instalada não expõe `flags` diretamente.

O script usa `lief.parse()` e acessa somente atributos públicos; diferenças
entre versões são representadas como campos ausentes em vez de inventar
valores. O arquivo de entrada é hashado antes e depois da análise e a saída é
gravada atomicamente.

Referências: [LIEF](https://github.com/lief-project/LIEF) e sua [licença
Apache-2.0](https://github.com/lief-project/LIEF/blob/main/LICENSE).
