---
name: libfuzzer
type: fuzzer
description: "libFuzzer (LLVM) C/C++ con Clang: harness, -fsanitize=fuzzer, corpus, sanitizers, triage. Compatible AFL++."
---

# libFuzzer (extracto)

## Método
1. `apt install clang llvm` (o `clang-18 llvm-18`); macOS `brew install llvm`. Linux x86_64 mejor soporte. `clang++ --version`.
2. Harness estrecho, rápido (meta 100s–1000s exec/s/core), determinista:
```c++
#include <stdint.h>
#include <stddef.h>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;
  target(data, size);
  return 0; // no-cero reservado
}
```
Reglas: aguanta vacío/enorme/malformado; nunca `exit()`; une hilos; resetea estado global; sin RNG; un formato por harness. Complejo: `FuzzedDataProvider.h` (`ConsumeIntegral<T>()`, `ConsumeBytesWithTerminator<char>(32,0xFF)`); varias funciones: primer byte selector (`mode % N`).
3. Compila con ASan por defecto:
```bash
clang++ -fsanitize=fuzzer,address -g -O2 -U_FORTIFY_SOURCE harness.cc target.cc -o fuzz
clang++ -fsanitize=fuzzer,address,undefined -g -O2 harness.cc target.cc -o fuzz # +UBSan
```
`-fsanitize=fuzzer` pone `main`+cobertura; `-DNO_MAIN` si hay `main`. Estática: `export CC=clang CFLAGS="-fsanitize=fuzzer-no-link -fsanitize=address"; export CXX=clang++ CXXFLAGS="$CFLAGS"; ./configure --enable-shared=no; make`; enlaza `clang++ -fsanitize=fuzzer -fsanitize=address harness.cc lib.a -o fuzz`.
CMake: `add_executable(fuzz main.cc harness.cc)`, `target_compile_definitions(fuzz PRIVATE NO_MAIN=1)`, `target_compile_options(fuzz PRIVATE -g -O2 -fsanitize=fuzzer -fsanitize=address)`, `target_link_libraries(fuzz -fsanitize=fuzzer -fsanitize=address)`; build `cmake -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ . && cmake --build .`
UBSan solo: `clang++ -fsanitize=fuzzer,undefined -g -O2 harness.cc target.cc -o fuzz`. MSan: `clang++ -fsanitize=fuzzer,memory -g -O2 harness.cc target.cc -o fuzz` (recompila todas las deps).
4. Corpus: `mkdir corpus/` + seeds válidos del test suite/ejemplos (sin seeds arranca de cero). Minimiza: `mkdir minimized_corpus/` antes de `./fuzz -merge=1 minimized_corpus/ corpus/`.
5. Campaña que sigue tras crashes: `./fuzz -fork=1 -ignore_crashes=1 corpus/`. Opciones: `-max_len=4000` (≈2× entrada mínima realista), `-timeout=2`, `-dict=./format.dict`, `-close_fd_mask=3` (cierra stdout/stderr, acelera), `-help=1`, `-seed=N` reproduce (1 core). Multicore: `./fuzz -jobs=4 -workers=4 -fork=1 -ignore_crashes=1 corpus/` (`-jobs`=4 campañas secuenciales, `-workers`=procesarlas en paralelo con 4 procesos, casos compartidos) o `-fork=4`; en serio, AFL++.
6. Reproduce/triage: `./fuzz ./crash-<hash>`; todo el corpus sin fuzzear: `./fuzz -runs=0 corpus/`. Salida: `cov:` aristas, `corp: X/Yb`, `exec/s`, `rss:`; `NEW`=cobertura nueva, `REDUCE`=minimizado. Crash a `./crash-<hash>` (hex/UTF-8/Base64).

## Cobertura (source-based)
```bash
clang++ -fsanitize=fuzzer -fprofile-instr-generate -fcoverage-mapping harness.cc target.cc -o fuzz
LLVM_PROFILE_FILE="coverage-%p.profraw" ./fuzz -runs=10000 corpus/
llvm-profdata merge -sparse coverage-*.profraw -o coverage.profdata
llvm-cov show ./fuzz -instr-profile=coverage.profdata -format=html > coverage.html
```
Plateau: seeds, diccionario, structure-aware (libprotobuf-mutator), días/semanas. Custom: `extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed)` y `extern "C" size_t LLVMFuzzerCustomCrossOver(const uint8_t *Data1, size_t Size1, const uint8_t *Data2, size_t Size2, uint8_t *Out, size_t MaxOutSize, unsigned int Seed)` (devuelven new_size).

## Trampas
| Síntoma | Arreglo |
|---|---|
| Sin crashes en horas / cobertura plana | seeds + diccionario; revisa harness; más tiempo |
| <100 exec/s | `-close_fd_mask=3`, menos logging, target más estrecho |
| OOM (ASan reserva ~20TB virtuales) | `-rss_limit_mb=0`; stack: `ASAN_OPTIONS=stack_size=8388608` |
| Para al primer crash | `-fork=1 -ignore_crashes=1` |
| Crash no reproducible | no-determinismo: RNG, estado global, hilos sueltos |
| Error de enlace `-fsanitize=fuzzer` | no es Clang / LLVM mal instalado |
| Proyecto GCC no compila en Clang | AFL++ con `gcc_plugin` |
| Crash sin ASan | recompila con `-fsanitize=address` (2–4× más lento; `-fsanitize-recover=address` no-fatal) |
| Falsos con fortify | `-U_FORTIFY_SOURCE`; `ASAN_OPTIONS=verbosity=1:abort_on_error=1`, `detect_leaks=0` si molesta |

Diccionario: skill fuzzing-dictionary (`-dict=`).
