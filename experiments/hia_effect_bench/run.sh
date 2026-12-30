#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
ulimit -c 0
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
[[ $# == 7 && $(uname -m) == x86_64 && $(uname -s) == Linux ]]
D=$(dirname "$(realpath -e -- "$0")")
CPU=$1
[[ $CPU =~ ^[0-9]+$ ]]
Z=$2
HE=$(realpath -e -- "$3")
RT=$(realpath -e -- "$4")
HIA=$(realpath -e -- "$5")
IM=$(realpath -e -- "$6")
work=$(realpath -- "$7")
mkdir -m700 "$work"
mkdir -m700 "$work/tmp"
export TMPDIR="$work/tmp"
export RUSTC="$(command -v "${RUSTC:-rustc}")"
P=python3.12
for mode in size bulk; do
    taskset -c "$CPU" "$Z" -IB "$D/build.py" "$HE" "$RT" "$HIA" "$IM" "$work/$mode" "$mode"
    taskset -c "$CPU" "$Z" -IB "$D/measure.py" "$HE" "$IM" "$work/$mode" train
done
bulk="$work/bulk"
"$P" -IB "$D/stats.py" train "$bulk"
for split in A B; do
    taskset -c "$CPU" "$Z" -IB "$D/measure.py" "$HE" "$IM" "$bulk" "$split"
done
"$P" -IB "$D/stats.py" summarize "$bulk"
"$P" -IB "$D/held_vm.py" "$HE" "$IM" "$bulk"
"$P" -IB "$D/test_delivery.py" "$IM" "$bulk"
