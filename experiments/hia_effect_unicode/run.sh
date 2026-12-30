#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
ulimit -c 0
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
[[ $# == 12 && $(uname -s) == Linux && $(uname -m) == x86_64 ]]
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
BLOCK=$(realpath -e -- "${11}")
work=$(realpath -- "${12}")
export RUSTC="$(command -v "${RUSTC:-rustc}")"
bash "$D/build.sh" "$SEED" "$SECOND" "$BLOCK" "$ET" "$RT" "$work"
mkdir -m700 "$work/tmp" "$work/held"
export TMPDIR="$work/tmp"
cp "$BLOCK"/{author.py,cases.py} "$work/tmp/"
cp "$D/plan.hia.in" "$work/tmp/"
for index in 0 1 2 3; do
    mode=$index
    if [[ $index == 3 ]]; then
        mode=1
        sed '/^    tiny(o, w)$/r '"$D"'/twin.hia.in' "$D/plan.hia.in" >"$work/tmp/plan.hia.in"
    fi
    python3.12 -IB "$work/tmp/author.py" "$HE" "$EW" "$ET" "$work/ordinary.flat" "$mode" >"$work/tmp/generated"
    cmp "$work/$index.hepta" "$work/tmp/generated"
done
python3.12 -IB "$BLOCK/compare_suite.py" "$RT/hia/tests/constructor_cases.py" "$work/originals.json"
cmp "$BLOCK/originals.json" "$work/originals.json"
python3.12 -IB "$ET/literal.py" "$work/bytes.bin"
python3.12 -IB "$EM/tokens.py" "$work/tokens.bin"
python3.12 -IB "$D/inputs.py" "$BLOCK" "$D/frozen.json"
python3.12 -IB "$D/follow.py" "$BLOCK" "$D/held.json"
cp "$work"/{ordinary.o,ordinary.flat,existing.o,groups.o,block.o,split.o,bytes.bin,tokens.bin,{0,1,2,3}.{o,tool}} "$work/held/"
for HIA_UNICODE_FOLLOW in 0 1; do
    export HIA_UNICODE_FOLLOW
    if [[ $HIA_UNICODE_FOLLOW == 0 ]]; then
        root=$work
        vm=vm
        rec=evidence
    else
        root=$work/held
        vm=held_vm
        rec=held
    fi
    taskset -c "$CPU" python3.12 -IB "$D/link.py" "$EB" "$BLOCK" "$root"
    "$Z" -IB "$D/check.py" "$root"
    cmp "$root/objects.json" "$D/$rec/objects.json"
    python3.12 -IB "$D/$vm.py" "$HE" "$RT" "$BLOCK" "$root/vm.json"
    python3.12 -IB - "$root" "$D/$rec" <<'PY'
from pathlib import Path
import sys,json,hashlib
root,rec = map(Path,sys.argv[1:])
evidence = json.loads((rec/"runs.json").read_bytes())
for k,name in (("vm","vm"),("atlas","frames")):
    if hashlib.sha256((root/(name+".json")).read_bytes()).hexdigest()!=evidence[k]:
        raise RuntimeError(k)
PY
    python3.12 -IB "$D/score.py" "$D/$rec"
    if [[ ${MEASURE:-1} == 1 ]]; then
        taskset -c "$CPU" python3.12 -IB "$D/measure.py" "$BLOCK" "$root"
        python3.12 -IB "$D/score.py" "$root"
    fi
done
"$Z" -IB "$D/copies.py" "$work/held"
cmp "$work/held/copy.json" "$D/held/copy.json"
python3.12 -IB "$D/review.py"
