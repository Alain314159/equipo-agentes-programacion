---
name: aflpp
type: fuzzer
description: "AFL++ multicore C/C++: instrumentación, main+secondaries, persistent, CMPLOG, cmin, triage."
---

# AFL++ (extracto)

## Método
1. `apt-cache show afl++` + matching `lld` (`apt install afl++ lld-17`), o `docker pull aflplusplus/aflplusplus:stable`, o fuente (`LLVM_CONFIG=llvm-config-18`). Wrapper completo:
```bash
cat <<'EOF' > ./afl++
#!/bin/sh
AFL_VERSION="${AFL_VERSION:-"stable"}"
case "$1" in
 host) shift; bash -c "$*";;
 docker) shift; /usr/bin/env docker run -i --privileged -v ./:/src --rm --name "afl_fuzzing_$$" "aflplusplus/aflplusplus:$AFL_VERSION" bash -c "cd /src && bash -c \"$*\"";;
 *) echo "Usage: $0 {host|docker}"; exit 1;;
esac
EOF
chmod +x ./afl++
``` Sin `-t`: `-ti` aborta sin TTY (CI/agentes), afl-fuzz imprime líneas planas. Args unidos en string: nombres con espacios se parten. `docker ps --no-trunc` distingue instancias.
2. VM dedicada (desactiva protecciones, nunca producción/dev): tras reboot `./afl++ host afl-system-config` (docker-only: vía `--privileged`). Máximo: `afl-persistent-config && update-grub && reboot`; verifica `mitigations=off` en `/proc/cmdline`.
3. Harness libFuzzer (persistent, rápido si stability ≥85%): valida tamaño, resetea global, determinista, sin `exit()`/fugas. Sin harness: stdin, fichero `@@` (mejor `fmemopen`), argv `argv-fuzz-inl.h`+`AFL_INIT_ARGV()`.
4. Compila: LTO (`afl-clang-lto`) → LLVM (`afl-clang-fast`) → GCC (`afl-gcc-fast`/`afl-g++-fast` C++, versión=plugin; `./afl++ docker afl-g++-fast -DNO_MAIN=1 -O2 -fsanitize=fuzzer harness.cc main.cc -o fuzz`). `-g` por defecto.
```bash
./afl++ docker afl-clang-fast++ -DNO_MAIN=1 -O2 -fsanitize=fuzzer harness.cc main.cc -o fuzz
./afl++ docker AFL_USE_ASAN=1 afl-clang-fast++ -DNO_MAIN=1 -O2 -fsanitize=fuzzer harness.cc main.cc -o fuzz
./afl++ docker AFL_USE_UBSAN=1 afl-clang-fast++ -DNO_MAIN=1 -O2 -fsanitize=fuzzer,undefined harness.cc main.cc -o fuzz
```
Librerías/objetos: `-fsanitize=fuzzer-no-link`. CMPLOG/RedQueen: build `./afl++ docker AFL_LLVM_CMPLOG=1 make`; instancia secundaria `./afl++ docker afl-fuzz -c0 -S cmplog -i seeds -o state -- ./fuzz >cmplog.log 2>cmplog.error </dev/null &`.
5. Seeds ≥1 no vacío (`mkdir seeds; echo aaaa > seeds/minimal_seed`); reales mejor. Diccionario `-x dict.dict` (autodict `AFL_LLVM_DICT2FILE`+lto).
6. `./afl++ docker afl-fuzz -i seeds -o out -- ./fuzz`; `-G 4000` máx input (default 1048576), `-t 1000` ms/caso (default 1000), `-m 1000` MB (default 0=sin límite; nunca ASan: 20TB). Env `AFL_TMPDIR=/dev/shm` siempre; lento (>10ms) `AFL_FAST_CAL=1`; CI `AFL_EXIT_ON_TIME=3600` (1 h sin paths nuevos = parar)/`AFL_EXIT_WHEN_DONE=1`/`AFL_NO_UI=1`. Evita `AFL_NO_ARITH/SHUFFLE_QUEUE/DISABLE_TRIM`.
7. Multicore (1 ASan por 4–8 sin sanitizer):
```bash
./afl++ docker afl-fuzz -M primary -i seeds -o state -- ./fuzz >primary.log 2>primary.error </dev/null &
./afl++ docker afl-fuzz -S secondary01 -i seeds -o state -- ./fuzz >s01.log 2>s01.error </dev/null &
```
`</dev/null` obligatorio (sin él SIGTTIN→`Stopped`). `AFL_FINAL_SYNC=1` solo primary (cmin); `AFL_TESTCACHE_SIZE=100` todas. Monitor `watch -n5 --color ./afl++ docker afl-whatsup state/` (host); parar `kill $(jobs -p)`.
8. `out/default/{queue,crashes,hangs,fuzzer_stats,plot_data,cmdline}`; lee execs/sec, cycles, corpus, crashes, stability (~100%). `afl-whatsup out`; `./afl++ docker afl-plot out/default out_graph/` (imagen trae gnuplot-nox; host: `apt install gnuplot`). Reproduce `./afl++ docker ./fuzz out/default/crashes/id:...`; minimiza `afl-cmin -i out/default/queue -o minimized_corpus -- ./fuzz`.

## Trampas
| Síntoma | Arreglo |
|---|---|
| <1k exec/s | persistent mode (harness libFuzzer): 10–20× vs fork server |
| stability <85% | no-determinismo: stdin/fichero o harness que resetee estado |
| Error plugin GCC | versión GCC = build AFL++; `gcc-$V-plugin-dev` |
| Sin crashes | recompila `AFL_USE_ASAN=1` (1 job ASan basta) |
| Memoria excedida con ASan | quita `-m`; stack: `ASAN_OPTIONS=stack_size=...` |
| Plateau (`cycles_wo_finds`) | diccionario, seeds dirigidos a gaps, más cores/estrategias, CMPLOG |
