---
name: fuzzing-dictionary
type: technique
description: "Diccionarios de fuzzing: extraer keywords/magic bytes/tokens de fuente, headers, binarios y specs; sintaxis y uso en libFuzzer/AFL++/cargo-fuzz. Parser/protocolo/formato o cobertura atascada en validación."
---

# Fuzzing Dictionary (extracto)

Úsalo en parsers, protocolos y formatos, o si la cobertura se atasca en validación/comparaciones con strings fijos. Sáltalo en algoritmos puros sin formato o con cobertura ya alta. Mismo formato en libFuzzer, AFL++ y cargo-fuzz.

## Método
1. Crea `dictionary.dict`: un token atómico por línea, `#` comenta:
```conf
kw1="blah"
kw2="\"ac\\dc\""      # \\ backslash, \" comilla
kw3="\xF7\xF8"        # \xAB hex para no imprimibles
"foo\x0Abar"          # nombre= opcional
png_magic="\x89PNG\r\n\x1a\n"
"GET"
"Content-Type"
"HTTP/1.1"
```
Incluye: keywords/comandos, headers, magic bytes y chunk types (`IHDR PLTE IDAT IEND`, JPEG `\xFF\xD8`/`\xFF\xD9`), delimitadores (`: = { }`), boundary values (`"0" "-1" "2147483647"`), config (`true false null`, `[general]`).
2. Genera combinando fuentes (cobertura más ancha que una sola):
```bash
grep -o '".*"' header.h > header.dict
man curl | grep -oP '^\s*(--|-)\K\S+' | sed 's/[,.]$//' | sed 's/^/"&/; s/$/&"/' | sort -u > man.dict
strings ./binary | sed 's/^/"&/; s/$/&"/' > strings.dict
```
O LLM: «dictionary file for fuzzing a <PNG parser>; each line kw="value"; magic bytes, chunk types, header values; hex escapes "\xF7\xF8"». Prehechos: AFLplusplus/dictionaries y `*.dict` en OSS-Fuzz/projects.
3. AFL++ autodictionary (extrae de comparaciones en compilación):
```bash
export AFL_LLVM_DICT2FILE=auto.dict
afl-clang-lto++ target.cc -o target
afl-fuzz -x auto.dict -i in -o out -- ./target
```
4. Conecta y mide con/sin diccionario (cobertura):
```bash
./fuzz -dict=./dictionary.dict corpus/                       # libFuzzer
afl-fuzz -x keywords.dict -x formats.dict -i in -o out -- ./target @@  # AFL++: varios -x
cargo fuzz run fuzz_target -- -dict=./dictionary.dict        # cargo-fuzz (backend libFuzzer)
```
libFuzzer: tokens insertados/sustituidos en mutación; entradas > `-max_len` se ignoran; `-print_final_stats=1` para efectividad. AFL++: tokens en deterministic+havoc, efectividad en stats. go-fuzz sin soporte: siembra corpus con tokens (`grep -o '".*"' dict.txt | tr -d '"'`, un fichero por token) y `go-fuzz -bin=./target-fuzz.zip -workdir=.`.

## Trampas
| Error | Arreglo |
|---|---|
| Frases enteras | tokens atómicos, no prosa |
| Duplicados | `sort -u` (queman presupuesto de mutación) |
| Miles de entradas | 50–200 relevantes rinden más; poda |
| Bytes binarios manglados | escapes `\xXX` siempre |
| Sin comentarios | secciones con `#`, auditable |
| No carga | ruta/formato: mira errores de parseo en salida del fuzzer |
| Sin mejora de cobertura | tokens no son los del target: lee el código, otra fuente |
| Errores de sintaxis | escapa `\\` y `\"`; valida con run de prueba |
| Entradas ignoradas | acorta o sube `-max_len` |

Complementa corpus (estructura) con diccionario (keywords); valida con coverage-analysis.
