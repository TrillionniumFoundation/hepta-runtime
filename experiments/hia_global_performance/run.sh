#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Only execute these fixed mathematical programs after independent checks.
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
GL=$(realpath -e -- "$5")
ML=$(realpath -e -- "$6")
KIT=$(realpath -e -- "$7")
HIA=$(realpath -e -- "$8")
M=$(realpath -e -- "$9")
export RUSTC="$(realpath -e -- "${10}")"
W=$(realpath -- "${11}")
mkdir -m700 "$W" "$W/main" "$W/pair" "$W/tmp"
export TMPDIR="$W/tmp"
export HIA_PAIR_FOLLOW=0
P=python3.12
"$Z" -IB "$D/fetch.py" "$HE" "$RT" "$GL" "$ML" "$KIT" "$HIA" "$M" "$W/main"
cp "$W/main"/{checks.json,pair_original.o,pair_flat.o,pair_flow.o,pair_chosen.o,pair_product.o} "$W/pair/"
HIA_PAIR_FOLLOW=1 "$Z" -IB "$D/proposal.py" "$HE" "$GL" "$ML" "$KIT" "$HIA" "$M" "$W/pair"
for d in main pair;do
    if [[ $d == pair ]]; then export HIA_PAIR_FOLLOW=1; fi
    "$P" -IB "$D/build.py" "$W/$d"
    "$Z" -IB "$D/peers.py" "$W/$d"
    for f in checks linked peers; do
        cmp "$W/$d/$f.json" "$D/$d/$f.json"
    done
    if [[ $d == pair ]]; then cmp "$W/$d/choices.json" "$D/$d/choices.json"; fi
    if [[ ${MEASURE:-1} == 1 ]]; then
        taskset -c "$CPU" "$P" -IB "$D/measure.py" "$W/$d"
        "$P" -IB "$D/score.py" "$W/$d"
    fi
done
"$P" -IB "$D/review.py"
