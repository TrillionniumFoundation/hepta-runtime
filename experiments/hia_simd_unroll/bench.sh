#!/usr/bin/env bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
export LC_ALL=C
if [ "$#" -ne 3 ]; then
    echo 'usage: bash bench.sh ORIGINAL_NEON_OBJECTS ORIGINAL_BINDINGS_JSON NEW_RESULT_DIR' >&2
    exit 2
fi
test "$(uname -sm)" = "Linux aarch64"
D=$(cd -- "$(dirname -- "$0")" && pwd -P)
O=$(cd -- "$1" && pwd -P)
B=$(realpath -e -- "$2")
mkdir -m 700 -- "$3"
cd -- "$3"
exec > >(tee run.log) 2>&1
node "$D/build.mjs" bench "$O" "$B"
node "$D/../hia_simd_timing/strong.mjs"
bash driver.sh "$D"
