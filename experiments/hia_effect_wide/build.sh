#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Native-only compiler build. No Python or cross-language compiler is used here.
set -euo pipefail
umask 077
ulimit -c 0
export LC_ALL=C
D=$(dirname "$(realpath -e -- "$0")")
SEED=$(realpath -e -- "$1")
SECOND=$(realpath -e -- "$2")
mkdir -m700 "$3"
cd "$3"
check() {
    local got
    got=$(sha256sum <"$1")
    [[ "$got" == "$2  -" ]] || { printf 'different %s\n' "$1" >&2; exit 1; }
}
check "$SEED" 5bc24e4c9d15015e0d18a2395b8eb04381cc5c096b205a9cee50da2e3166c8fe
check "$SECOND" e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9
cp "$D/wide.hepta" .
check wide.hepta c05f31715052554e7c3eca42ac5e8c42dcbc3a73939b7214a9b2e554d01ca006
patch --batch --quiet --fuzz=0 -o move.hepta wide.hepta <"$D/move.patch"
check move.hepta c6587c7f7716234f8bc12003afbcbf874b599788e15f0a649ef2dd7d6c3c6dee
for name in wide move; do
    case "$name" in
        wide) expected=e1778d34c5d9d32263d1ef36dd0396b0fd7edffbbae8e765ef552715cca81825 ;;
        move) expected=b670af71079043cee548a1a69c80814f9dc06702894092e905d9eff975f4b058 ;;
    esac
    timeout 30 "$SEED" <"$name.hepta" >"$name"
    timeout 30 "$SECOND" <"$name.hepta" >"$name.second"
    cmp "$name" "$name.second"
    check "$name" "$expected"
    chmod 500 "$name"
done
