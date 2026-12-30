#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
ulimit -c 0
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
[[ $# == 8 && $(uname -s) == Linux && $(uname -m) == x86_64 ]]
D=$(dirname "$(realpath -e -- "$0")")
CPU=$1
[[ $CPU =~ ^[0-9]+$ ]]
Z=$2
HE=$(realpath -e -- "$3")
SEED=$(realpath -e -- "$4")
SECOND=$(realpath -e -- "$5")
IM=$(realpath -e -- "$6")
EB=$(realpath -e -- "$7")
work=$(realpath -- "$8")
export RUSTC="$(command -v "${RUSTC:-rustc}")"
bash "$D/build.sh" "$HE" "$SEED" "$SECOND" "$work"
mkdir -m700 "$work/tmp"
export TMPDIR="$work/tmp"
for kind in mul shift lowbyte; do
    python3.12 -IB "$D/generate.py" "$HE" "$kind" >"$work/$kind.regenerated"
    cmp "$work/$kind.hepta" "$work/$kind.regenerated"
done
"$Z" -IB "$D/inspect_loop.py" "$HE" "$IM" "$work"
taskset -c "$CPU" python3.12 -IB "$D/assembly_ns.py" "$HE" "$work"
taskset -c "$CPU" python3.12 -IB "$D/measure.py" "$EB" "$work"
python3.12 -IB "$D/results.py" "$work"
python3.12 -IB "$D/delivery.py" "$HE" "$work"
