#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
ulimit -c 0
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
[[ $# == 11 && $(uname -s) == Linux && $(uname -m) == x86_64 ]]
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
EM=$(realpath -e -- "$9")
ET=$(realpath -e -- "${10}")
work=$(realpath -- "${11}")
export RUSTC="$(command -v "${RUSTC:-rustc}")"
bash "$D/build.sh" "$SEED" "$SECOND" "$ET" "$RT" "$work"
mkdir -m700 "$work/tmp"
export TMPDIR="$work/tmp"
for index in 0 1 2; do
    python3.12 -IB "$D/author.py" "$HE" "$EW" "$ET" "$work/ordinary.flat" "$index" >"$work/tmp/generated"
    cmp "$work/$index.hepta" "$work/tmp/generated"
done
python3.12 -IB "$D/compare_suite.py" "$RT/hia/tests/constructor_cases.py" "$work/originals.json"
cmp "$D/originals.json" "$work/originals.json"
python3.12 -IB "$ET/literal.py" "$work/bytes.bin"
python3.12 -IB "$EM/tokens.py" "$work/tokens.bin"
taskset -c "$CPU" python3.12 -IB "$D/link.py" "$EB" "$work"
"$Z" -IB "$D/check.py" "$work"
python3.12 -IB "$D/vm.py" "$HE" "$RT" "$work/vm.json"
cmp "$D/evidence/vm.json" "$work/vm.json"
taskset -c "$CPU" python3.12 -IB "$D/measure.py" "$work"
python3.12 -IB "$D/stats.py" "$work"
