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
cp "$D/lane.hepta" "$D/private.hepta" .
for name in gather duet short; do
    patch --batch --quiet --fuzz=0 -o "$name.hepta" lane.hepta <"$D/$name.patch"
done
for name in lane gather duet short private; do
    case "$name" in
        lane)
            source=8816c10e613e5927c05693c807858a5117a8e2633c90469942bd84b57746e912
            expected=1fe22843b6143bac5b211ea6869035c60f8cc5e5fdc03d35a72f41dd6f5c50e3 ;;
        gather)
            source=3a4b3797f0f3b624b18ed7faf5bfbc979017fbe6e6eb0a9daf23a0c0c707af20
            expected=7235cc61ccb33d04754979621294779b5147727c1e67efe0b1d34c1969806df9 ;;
        duet)
            source=987e669f169124e33a53f005f875a887d2bd69a224becdeb5ca45bb8ece31a05
            expected=5098e65c59e07f7895195a787a98885fd22c6074c7af69e13070ef9ac3c311f8 ;;
        short)
            source=ba765d611497ff6e7bff4dd7284f54f56a20f50d87db2592e3cc35be93bf2add
            expected=9aa065fd1a887fe6b1ce03ba42e9b10608848594423be61c76d6d11e8a5e35a6 ;;
        private)
            source=39c7f8d918e96dff28027583bb1540e8a9605589a08303eceef1f25064445610
            expected=be808871927d2560aec2a7e79223189149ad30ee9e01cfff9afb0dc760e3b280 ;;
    esac
    check "$name.hepta" "$source"
    timeout 30 "$SEED" <"$name.hepta" >"$name"
    timeout 30 "$SECOND" <"$name.hepta" >"$name.second"
    cmp "$name" "$name.second"
    check "$name" "$expected"
    rm "$name.second"
    chmod 500 "$name"
done
