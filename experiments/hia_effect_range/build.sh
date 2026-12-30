#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Native-only compiler build. No Python or cross-language compiler is used here.
set -euo pipefail
umask 077
ulimit -c 0
export LC_ALL=C
D=$(dirname "$(realpath -e -- "$0")")
HE=$(realpath -e -- "$1")
SEED=$(realpath -e -- "$2")
SECOND=$(realpath -e -- "$3")
mkdir -m700 "$4"
cd "$4"
check() {
    local got
    got=$(sha256sum <"$1")
    [[ "$got" == "$2  -" ]] || { printf 'different %s\n' "$1" >&2; exit 1; }
}
check "$SEED" 5bc24e4c9d15015e0d18a2395b8eb04381cc5c096b205a9cee50da2e3166c8fe
check "$SECOND" e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9
source_file="$HE/examples/hia_bootstrap/selfhost.hepta"
check "$source_file" 30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35
for name in indexed hybrid; do
    patch --batch --quiet --fuzz=0 -o "$name.hepta" "$source_file" < "$D/$name.patch"
    case "$name" in
        indexed) expected=7fae6b73d3d4b00572ed6f858a9e2b927fa9cbf3910bb67f5cefbb5114a77a6c ;;
        hybrid) expected=94d448b287a327a2f11e0ea4bc33b183f6ed09627ea60d400e802906e16fd33b ;;
    esac
    timeout 30 "$SEED" <"$name.hepta" >"$name"
    timeout 30 "$SECOND" <"$name.hepta" >"$name.second"
    cmp "$name" "$name.second"
    check "$name" "$expected"
    chmod 500 "$name"
done
