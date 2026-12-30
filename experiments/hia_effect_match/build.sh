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
cp "$D/tile.hepta" .
check tile.hepta dfbdfb434c572cef78f0bd1e110a93cf57ab374da4d9fc78c6e8d13baffe80c9
patch --batch --quiet --fuzz=0 -o keyed.hepta tile.hepta <"$D/keyed.patch"
check keyed.hepta 858c5690f5081bed0c165cbe145aa9788717fd57afcf77a1a0c9c318db0347dd
for name in tile keyed; do
    case "$name" in
        tile) expected=16d537be14e0c392b213729dbac6d458ea9623cf801c220598a0e6158f6fcb14 ;;
        keyed) expected=4bd97a8ccfaff877604e8fbc201631141e2a6d4c535788b9496e32fe208830dd ;;
    esac
    timeout 30 "$SEED" <"$name.hepta" >"$name"
    timeout 30 "$SECOND" <"$name.hepta" >"$name.second"
    cmp "$name" "$name.second"
    check "$name" "$expected"
    chmod 500 "$name"
done
