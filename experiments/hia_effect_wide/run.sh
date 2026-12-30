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
PRIOR=$(realpath -e -- "$7")
EB=$(realpath -e -- "$8")
work=$(realpath -- "$9")
export RUSTC="$(command -v "${RUSTC:-rustc}")"
bash "$D/build.sh" "$SEED" "$SECOND" "$work"
mkdir -m700 "$work/tmp"
export TMPDIR="$work/tmp"
for kind in wide move; do
    python3.12 -IB "$D/author.py" "$HE" "$RT" "$kind" >"$work/$kind.regenerated"
    cmp "$work/$kind.hepta" "$work/$kind.regenerated"
done
"$Z" -IB "$D/check.py" "$HE" "$RT" "$work"
python3.12 -IB "$D/inspect_image.py" "$work"
taskset -c "$CPU" python3.12 -IB "$D/measure.py" "$HE" "$EB" "$PRIOR" "$work"
python3.12 -IB "$D/results.py" "$work"
python3.12 -IB "$D/delivery.py" "$HE" "$RT" "$PRIOR" "$work"
