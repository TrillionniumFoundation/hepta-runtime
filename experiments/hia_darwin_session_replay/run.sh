#!/usr/bin/env bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Trusted Hepta and runtime trees only. Work stays private to this invocation.
set -euo pipefail
umask 077
test "$(uname -sm)" = "Darwin arm64"
H="$(cd "$1" && pwd -P)"
HERE="$(cd "$(dirname "$0")" && pwd -P)"
W=$(mktemp -d)
trap 'rm -rf -- "$W"' EXIT
export TMPDIR="$W"
E="$H/experiments"
D="$E/hia_darwin_mcp_session"
OLD="$E/hia_darwin_mcp_router"
P="$E/hia_darwin_cross_source"
SIX="$E/hia_darwin_self_cross"
SYN="$E/hia_darwin_syntax"
S="$W/source/offline"
K="$W/kit"
X="$W/hia-session"
PY=(/usr/bin/python3 -ISB)
"${PY[@]}" "$P/sources.py" "$H" "$W/source"
"${PY[@]}" "$D/prepare.py" "$S" "$SIX" "$K"
"${PY[@]}" "$D/vectors.py" "$K" | cmp - "$D/vectors.json"
echo 'Build and check four generations of the 23-module compiler'
"${PY[@]}" "$K/build.py" "$X" | tee "$W/boot.json"
"${PY[@]}" "$D/adapter.py" "$X" "$SYN" "$S/mobile_check.py" "$W/local"
printf '%s\n' '{"name":"hia_lookup","arguments":{"query":"spec int.add.wrap"}}' |
  "${PY[@]}" "$W/local/agent.py" "$W/local"
echo 'Reconstruct the pinned fixtures using one-shot calls'
"${PY[@]}" "$HERE/fixtures.py" "$H" "$W/local" "$W"
echo 'Run the original stdio client and compare the raw reference'
"${PY[@]}" "$D/replay_test.py" "$W/local" "$SYN" "$H/tools" "$W/trace.xz"
echo 'Compare with one command per frame and test interactive segmentation'
"${PY[@]}" "$OLD/prepare.py" "$S" "$SIX" "$W/old"
"${PY[@]}" "$W/old/build.py" "$W/hia-wire" | cmp - "$OLD/boot.json"
"${PY[@]}" "$D/trace_again.py" "$X" "$W/hia-wire" "$W/trace.xz"
