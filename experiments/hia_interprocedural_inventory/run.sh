#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Trusted, private directories only. No task binaries outside the fixed test list.
set -euo pipefail
umask 077
[[ $# == 3 && $(uname -m) == x86_64 && $(uname -s) == Linux ]]
D=$(dirname "$(realpath -e -- "$0")")
cpu=$1
Z=$(realpath -e -- "$2")
work=$(realpath -- "$3")
mkdir -m700 "$work"
export TMPDIR="$work/tmp"
mkdir -m700 "$TMPDIR"
opts=(--home "$B" --baseline-source "$SRC" --paired-source "$Q" --hepta-root "$HE"
      --checker "$R" --experiments "$EXPS" --hia "$HIA" --reg "$REG")
"$Z" -IB "$D/verify.py" "$I" "$RT" "$work/objects" "${opts[@]}" > "$work/proof.json"
cmp "$D/proof.json" "$work/proof.json"
cmp "$D/objects.sha256" "$work/objects/objects.sha256"
cp "$work/proof.json" "$work/objects/"
"$Z" -IB "$D/observe.py" "$I" "$work/objects" "$cpu" > "$work/samples.csv"
"$Z" -IB "$D/stats.py" "$work/proof.json" "$work/samples.csv" > "$work/stats.json"
