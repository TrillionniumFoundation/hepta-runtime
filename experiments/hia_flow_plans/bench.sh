#!/usr/bin/env bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
test "$(uname -sm)" = "Linux aarch64"
D="$(cd -- "$(dirname -- "$0")" && pwd)"
W=$(mktemp -d)
trap 'rm -rf -- "$W"' EXIT
node "$D/run.mjs" "$1" "$W"
cd "$W"
g++ --version
rustc --version
lscpu | grep -E 'Architecture|CPU implementer|Model name|CPU part' || true
g++ -std=c++17 -O3 -fno-lto -c "$D/controls.cpp" -o cpp.o
rustc --edition 2021 --crate-type lib -C opt-level=3 -C panic=abort --emit=obj "$D/controls.rs" -o rust.o
for name in flow_mix flow_exchange flow_logic flow_saturate z; do
  for prefix in typed flow; do
    objcopy --redefine-sym "$name=${prefix}_$name" "${prefix}_$name.o"
  done
done
g++ -std=c++17 -O3 -fno-lto -Wl,-z,noexecstack "$D/../hia_platform_probe/probe.cpp" flow_mix.o flow_exchange.o flow_logic.o flow_saturate.o z.o -o check
./check | grep -Fx 'cases=65536 calls=327680 checksum=c6a18805'
g++ -std=c++17 -O3 -fno-lto -Wl,-z,noexecstack "$D/bench.cpp" ./*.o -o bench
objdump -d cpp.o rust.o flow_mix.o flow_exchange.o flow_logic.o flow_saturate.o z.o
./bench | tee times
python3 -B "$D/summarize.py" <times
