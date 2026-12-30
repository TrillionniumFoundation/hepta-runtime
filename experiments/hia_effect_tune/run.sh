#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
ulimit -c 0
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
[[ $# == 10 && $(uname -s) == Linux && $(uname -m) == x86_64 ]]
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
work=$(realpath -- "${10}")
export RUSTC="$(command -v "${RUSTC:-rustc}")"
bash "$D/build.sh" "$SEED" "$SECOND" "$work"
mkdir -m700 "$work/tmp"
export TMPDIR="$work/tmp"
export HIA_TUNE_WAVE="${HIA_TUNE_WAVE:-2}"
case "$HIA_TUNE_WAVE" in
    1) manifest="$D/samples.json" ;;
    2) manifest="$D/fresh.json" ;;
    *) exit 2 ;;
esac
python3.12 -IB "$D/frozen.py" "$RT" "$manifest"
for kind in gather duet lane short; do
    python3.12 -IB "$D/generate.py" "$EW" "$HE" "$RT" "$kind" >"$work/tmp/recreated"
    cmp "$work/$kind.hepta" "$work/tmp/recreated"
done
trc="$RT/hia/native/text_result_constructor.hepta"
"$SECOND" <"$trc" >"$work/ordinary.flat"
sed '1s/ [^ ]*$/ selfhost_elf/' "$trc" | "$SECOND" >"$work/ordinary.o"
python3.12 -IB "$D/private.py" "$HE" "$EW" "$work/ordinary.flat" >"$work/tmp/recreated"
cmp "$work/private.hepta" "$work/tmp/recreated"
"$work/private" <"$work/ordinary.flat" >"$work/private.o"
bash "$EM/build.sh" "$SEED" "$SECOND" "$work/prior"
src="$RT/hia/native/process_list_page_wire_v1.hepta"
for kind in tile keyed; do
    "$work/prior/$kind" <"$src" >"$work/prior/$kind.flat"
    sed '1s/ [^ ]*$/ selfhost_elf/' "$src" | "$work/prior/$kind" >"$work/prior/$kind.o"
done
"$Z" -IB "$D/check.py" "$RT" "$EW" "$EM" "$work/prior" "$work"
HIA_TUNE_WAVE=1 taskset -c "$CPU" python3.12 -IB "$D/second.py" "$HE" "$RT" "$work"
python3.12 -IB "$D/verify_vm.py" "$HE" "$RT" "$EW" "$work"
taskset -c "$CPU" python3.12 -IB "$D/measure.py" "$HE" "$RT" "$EB" "$EW" "$work/prior" "$work"
mkdir -m700 "$work/report"
cp "$work"/{runs,policy,vm,second,object}.json "$work/summary.csv" "$work/report"
python3.12 -IB "$D/rows.py" "$work" "$work/report"
python3.12 -IB "$D/stats.py" "$work/report"
