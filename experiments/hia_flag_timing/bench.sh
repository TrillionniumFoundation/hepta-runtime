#!/usr/bin/env bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
export LC_ALL=C
if [ "$#" -ne 3 ]; then
    echo 'usage: bash bench.sh OBJECT_DIR BINDINGS_JSON NEW_RESULT_DIR' >&2
    exit 2
fi
test "$(uname -sm)" = "Linux aarch64"
D=$(cd -- "$(dirname -- "$0")" && pwd -P)
O=$(cd -- "$1" && pwd -P)
B=$(realpath -e -- "$2")
mkdir -m 700 -- "$3"
cd -- "$3"
W=$(pwd -P)
exec > >(tee run.log) 2>&1
node "$D/prepare.mjs" "$O" "$B" "$W"
cp "$D/bench.cpp" "$D/types.hpp" .
cpu=$(python3 -I -B -c 'import os; print(min(os.sched_getaffinity(0)))')
{
    uname -srmo
    node --version
    python3 --version
    g++ --version
    rustc -vV
    as --version
    ld --version
    objdump --version
    taskset --version
    taskset -pc $$
    echo "timing_cpu=$cpu"
    lscpu
    sha256sum "$D/"*.mjs "$D/bench.sh" bench.cpp types.hpp *.rs loops.cpp inline.S registry.inc controls.cpp *.o
} | tee environment.txt
set -x
g++ -O3 -mcpu=native -std=c++17 -fno-lto -c controls.cpp -o directcpp.o
rustc --edition 2021 --crate-type lib -C opt-level=3 -C target-cpu=native -C panic=abort \
  -C codegen-units=1 --emit=obj controls.rs -o directrust.o
g++ -O3 -mcpu=native -std=c++17 -fno-lto -fno-ipa-icf -c loops.cpp -o loops_cpp.o
rustc --edition 2021 --crate-type lib -C opt-level=3 -C target-cpu=native -C panic=abort \
  -C codegen-units=1 -A non_snake_case --emit=obj loops.rs -o loops_rust.o
g++ -c inline.S -o inline.o
g++ -O3 -mcpu=native -std=c++17 -fno-lto -Wl,-z,noexecstack bench.cpp \
    flow_mix.o flow_exchange.o flow_logic.o flow_saturate.o z.o \
    directcpp.o directrust.o loops_cpp.o loops_rust.o inline.o -o timing
set +x
objdump -d -w timing >disassembly.txt
nm -n -S timing >symbols.txt
node "$D/verify.mjs" >checked.json
taskset -c "$cpu" ./timing >raw.csv
node "$D/analyze.mjs"
sha256sum timing verified.json checked.json raw.csv summary.json disassembly.txt >measurements.sha256
cat measurements.sha256
