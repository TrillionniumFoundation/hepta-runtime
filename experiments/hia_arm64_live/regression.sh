#!/usr/bin/env bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
H=$(realpath -e "$1")
R=$(realpath -e "$2")
K=$(realpath -e "$3")
W=$4
D="$R/experiments/hia_six_live"
(
  cd "$D"
  sha256sum -c - <<'LIST'
5c948e1ac73c08af4c41fe8ef6bf91b212f1d5462179c281d803463ae940fad6  verify.py
1238f8d7105d3f0f5b7cd27a3ab5945d5ecd4efa11451d82f6fdb711d0ad2144  results.json
LIST
)
mkdir "$W" "$W/prior" "$W/hia_cross_mcp"
cp "$R/experiments/hia_cross_mcp/proposals.py" "$W/hia_cross_mcp/"
sed 's/len(c.catalog)==6/len(c.catalog)==8/' "$D/verify.py" > "$W/prior/verify.py"
"$Z" -IB "$W/prior/verify.py" "$H" "$K" | cmp - "$D/results.json"
echo six-target-replay-ok
