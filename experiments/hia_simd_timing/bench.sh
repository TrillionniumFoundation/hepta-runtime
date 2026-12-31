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
cp "$D/bench.cpp" .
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
    sha256sum "$D/"*.mjs "$D/bench.sh" bench.cpp loops.rs loops.cpp registry.inc *.o
} | tee environment.txt
set -x
g++ -O3 -mcpu=native -std=c++17 -fno-lto -ftree-vectorize -fopt-info-vec-all=vector.cpp.log \
  -c loops.cpp -o cpp.o
rustc --edition 2021 --crate-type lib -C opt-level=3 -C target-cpu=native -C panic=abort \
  -C codegen-units=1 -C debug-assertions=no --emit=obj loops.rs -o rust.o
g++ -O3 -mcpu=native -std=c++17 -fno-lto -Wl,-z,noexecstack bench.cpp \
  hia_batch_mix.o hia_batch_exchange.o hia_batch_logic.o hia_batch_saturate.o hia_batch_z.o \
  cpp.o rust.o -o timing
set +x
objdump -d -w timing >disassembly.txt
nm -n -S timing >symbols.txt
node "$D/verify.mjs" >checked.json
taskset -c "$cpu" ./timing >raw.csv
node "$D/analyze.mjs"
sha256sum timing verified.json checked.json raw.csv summary.json disassembly.txt >measurements.sha256
cat measurements.sha256
