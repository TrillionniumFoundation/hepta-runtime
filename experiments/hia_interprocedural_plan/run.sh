#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Run only pinned, built-in examples in a new private work directory.
set -euo pipefail
umask 077
D=$(dirname "$(realpath -e -- "$0")")
[[ $# == 3 && $(uname -m) == x86_64 && $(uname -s) == Linux ]]
cpu=$1
[[ $cpu =~ ^[0-9]+$ ]]
Z=$(realpath -e -- "$2")
work=$(realpath -- "$3")
mkdir -m700 "$work"
export TMPDIR="$work/tmp"
mkdir -m700 "$TMPDIR"
opts=(--home "$B" --baseline-source "$SRC" --paired-source "$Q" --hepta-root "$E"
      --checker "$R" --experiments "$EXPS" --hia "$HIA" --reg "$REG")
"$Z" -IB "$D/check.py" "$work/cases" "${opts[@]}" > "$work/report.json"
"$Z" -IB "$D/planner.py" "${opts[@]}" --package "$work/cases/credit" > "$work/credit.json"
cmp "$work/credit.json" "$work/cases/credit.json"
"$Z" -IB "$D/planner.py" "${opts[@]}" --package "$work/cases/credit" --check \
  < "$work/credit.json" > "$work/decision.json"
cd "$work/cases"
sha256sum --check --quiet --strict "$D/objects.sha256"
cmp objects.sha256 "$D/objects.sha256"
groups=(original local flat context flatreg contextreg)
names=(work unmask credit bias cancel sweep polynomial)
front=()
back=()
for tag in "${groups[@]}"; do
  for name in "${names[@]}"; do
    stem=${tag}_$name
    objcopy --redefine-sym "$name=$stem" "$stem.o" "linked_$stem.o"
    front+=("linked_$stem.o")
    back=("linked_$stem.o" "${back[@]}")
  done
done
g++ -std=c++17 -O3 -march=native -fno-exceptions -fno-rtti -Wall -Wextra -Werror -c "$D/driver.cpp" -o driver.o
g++ -no-pie -Wl,-z,noexecstack driver.o "${front[@]}" -o forward
g++ -no-pie -Wl,-z,noexecstack driver.o "${back[@]}" -o reverse
sha256sum --check --quiet --strict "$D/objects.sha256"
"$Z" -IB "$D/links.py"
for name in forward reverse; do
  taskset -c "$cpu" "./$name" > "$work/$name.csv"
done
"$Z" -IB "$D/stats.py" "$work/forward.csv" "$work/reverse.csv" > "$work/stats.json"
