#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
ulimit -c 0
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
[[ $# == 9 && $(uname -s) == Linux && $(uname -m) == x86_64 ]]
D=$(dirname "$(realpath -e -- "$0")")
CPU=$1
[[ $CPU =~ ^[0-9]+$ ]]
Z=$2
HE=$(realpath -e -- "$3")
RT=$(realpath -e -- "$4")
SEED=$(realpath -e -- "$5")
SECOND=$(realpath -e -- "$6")
EW=$(realpath -e -- "$7")
EB=$(realpath -e -- "$8")
work=$(realpath -- "$9")
export RUSTC="$(command -v "${RUSTC:-rustc}")"
bash "$D/build.sh" "$SEED" "$SECOND" "$work"
mkdir -m700 "$work/tmp"
export TMPDIR="$work/tmp"
python3.12 -IB "$D/frozen.py" "$D/samples.json"
for kind in tile keyed; do
    python3.12 -IB "$D/generate.py" "$EW" "$HE" "$RT" "$kind" >"$work/$kind.regenerated"
    cmp "$work/$kind.hepta" "$work/$kind.regenerated"
done
bash "$EW/build.sh" "$SEED" "$SECOND" "$work/prior"
src="$RT/hia/native/process_list_page_wire_v1.hepta"
for kind in wide move; do
    "$work/prior/$kind" <"$src" >"$work/prior/$kind.flat"
    sed '1s/ [^ ]*$/ selfhost_elf/' "$src" | "$work/prior/$kind" >"$work/prior/$kind.o"
done
"$Z" -IB "$D/check.py" "$RT" "$EW" "$work/prior" "$work"
python3.12 -IB "$D/vm.py" "$HE" "$RT" "$EW" "$work"
taskset -c "$CPU" python3.12 -IB "$D/measure.py" "$HE" "$EB" "$EW" "$work/prior" "$work"
python3.12 -IB "$D/stats.py" "$work"
taskset -c "$CPU" python3.12 -IB "$D/old.py" "$EW" "$work"
sed '1s/ [^ ]*$/ selfhost_elf/' "$src" | "$SECOND" >"$work/base.o"
python3.12 -IB "$D/delivery.py" "$work"
python3.12 -IB "$D/coverage.py" "$EW" "$RT" "$work"
