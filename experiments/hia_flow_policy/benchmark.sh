#!/usr/bin/env bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
D=$(dirname "$(realpath "$0")")
python3 -IB "$D/reviewed.py" "$@"
objcopy --redefine-sym flow_saturate=hia_select 1.o select.o
rustc --version
g++-14 --version | head -n1
rustc --edition=2021 --crate-type=lib --emit=obj -C opt-level=3 -C target-cpu=native -C panic=abort "$D/rust.rs" -o rust.o
g++-14 -std=c++17 -O3 -march=native -c "$D/cpp.cc" -o cpp.o
g++-14 -std=c++17 -O3 -march=native -DSAMPLE_SEED="${SAMPLE_SEED:-89173}" -c "$D/bench.cc" -o bench.o
g++-14 -Wl,-z,noexecstack bench.o 0.o select.o cpp.o rust.o -o profile
python3 -IB "$D/reviewed.py" --verify
taskset -c "$CPU" ./profile > samples.csv
python3 -IB "$D/summary.py" <samples.csv > summary.json
