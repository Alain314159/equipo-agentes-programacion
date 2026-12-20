---
name: fuzzing-obstacles
description: "Parchear barreras que frenan al fuzzer (checksum/hash, magic values, semillas por tiempo, estado no determinista) tras flag de build de fuzzing, sin falsos positivos. Usar si se atasca en validación o la cobertura deja regiones tras un checksum."
---

# Fuzzing obstacles

Compilación condicional: en build de fuzzing se neutraliza el obstáculo; producción intacta.
C/C++: `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`. Rust: `cfg!(fuzzing)` / `#[cfg(fuzzing)]`.
No parchear si basta corpus/diccionario, la validación es simple (magic bytes), ya hay fuzzing estructurado que la maneja, o saltarla da demasiados falsos positivos (FP).

## Método
1. Identificar: fuzzer + cobertura; código inalcanzable tras checksum/hash, `rand()`/`time()`/`srand()` con semilla del sistema, validación que rechaza casi todo, estado global variable entre corridas. Ayuda `-fprofile-instr-generate`.
2. Parchear solo ese obstáculo, uno cada vez, tras el flag. Documentar por qué es seguro.
3. Rebuild instrumentado, corrida corta, comparar cobertura antes/después (`llvm-cov`/`cargo-cov`: líneas/bloques/funciones, diversidad de corpus). Sin mejora = otro cuello de botella: perfilar.
4. Riesgo FP: ¿el código posterior asume lo validado? ¿crashea en estados imposibles en producción? Si sí, defaults seguros, no salto limpio.

## Patrones
Checksum (FP bajo si procesar no depende de él):
```c++
if (computed != expected_checksum) {
#ifndef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    return ERROR_INVALID_HASH;
#endif
}
```
Rust: `if checksum != expected { if !cfg!(fuzzing) { return Err(MyError::Hash); } }`

PRNG determinista (FP bajo): en fuzzing `srand(12345);`, si no `srand(time(NULL));` (con `#ifdef`/`#else`).

Validación con supuestos aguas abajo: saltarla sin más crea FP (p. ej. `validate_config` garantiza `config.x != 0`; sin ella, división por cero). En fuzzing, si valida mal, defaults:
```c++
#else
if (!validate_config(&config)) { config.x = 1; config.y = 1; }
#endif
```

Validación multietapa (FP medio: deserializar debe tolerar malformados): conservar checks baratos (magic bytes, tamaños guían al fuzzer), saltar caros solo en fuzzing:
```rust
validate_magic_bytes(data)?;
if !cfg!(fuzzing) { validate_structure(data)?; validate_checksums(data)?; validate_crypto_signature(data)?; }
deserialize_message(data)
```

## Comandos
- libFuzzer (macro automática con `-fsanitize=fuzzer`): `clang++ -g -fsanitize=fuzzer,address harness.cc target.cc -o fuzzer`
- AFL++ (macro vía wrappers): `afl-clang-fast++ -g -fsanitize=address target.cc harness.cc -o fuzzer` (o `afl-clang-lto`; considerar `AFL_LLVM_LAF_ALL`)
- honggfuzz: `hfuzz-clang++ -g -fsanitize=address target.cc harness.cc -o fuzzer`
- cargo-fuzz (cfg solo en sus builds; manual `RUSTFLAGS="--cfg fuzzing"`): `cargo fuzz build <target>` / `cargo fuzz run <target>`
- LibAFL (macro manual): `clang++ -g -fsanitize=address -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -c target.cc -o target.o`
Con sanitizers, para bugs en código recién alcanzable. Ejemplos reales: OpenSSL, crate `ogg`.

## Trampas
- Saltar toda validación en bloque → FP/inestabilidad; solo lo que bloquea cobertura.
- Parchear sin medir; macro ausente en alguna config/dependencia (verificar en todo).
- Bugs solo en build parcheado → estados inválidos del parche: revisar invariantes.
- No reproducir bugs de producción → divergencia excesiva: mantener validación crítica de estado, minimizar parches.
- Combinar: corpus semilla, diccionarios (magic sí, checksums no), fuzzing estructurado, mejor harness.
