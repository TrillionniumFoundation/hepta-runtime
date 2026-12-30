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
BLOCK=$(realpath -e -- "$3")
TUNE=$(realpath -e -- "$4")
SRC=$(realpath -e -- "$5/hia/native/text_result_constructor.hepta")
mkdir -m700 "$6"
bash "$BLOCK/build.sh" "$SEED" "$SECOND" "$TUNE" "$5" "$6/old"
cd "$6"
check() {
    local got
    got=$(sha256sum <"$1")
    [[ "$got" == "$2  -" ]] || { printf 'different %s\n' "$1" >&2; exit 1; }
}
check "$SEED" 5bc24e4c9d15015e0d18a2395b8eb04381cc5c096b205a9cee50da2e3166c8fe
check "$SECOND" e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9
check "$SRC" 785315acd60821313e4683df67e0b83c59c572d798ad3849efaa3108a9e36d58
cp old/{ordinary.o,ordinary.flat,existing.o} .
cp old/0.o groups.o
cp old/1.o block.o
cp old/2.o split.o
# Reserve function numbers for the new predicate and short-copy routines.
check "$BLOCK/0.hepta" 1d594c6b6f0d812c083de00a3ea36fd2d75b8bb1dd89b87ae5f7709acef1bafd
awk 'match($0,/f[0-9]+/){id=substr($0,RSTART+1,RLENGTH-1)+0;if(id>=8)sub(/f[0-9]+/,"f"(id+2))}1' "$BLOCK/0.hepta" > shifted
patch --batch --quiet --fuzz=0 -o 0.hepta shifted <"$D/0.patch"
for n in 1 2 3; do
    patch --batch --quiet --fuzz=0 -o "$n.hepta" 0.hepta <"$D/$n.patch"
done
for n in 0 1 2 3; do
    case "$n" in
        0)
            source=a5e3707f0bbbaee3b37a09a2bd474a01e4988ced228eef8ab8bce9582689ce8e
            expected=71a176422d498643df48867787a3b4f07eefeebe7fd2d6a6502c2288199312e2
            object=8a890366d49571d820c30b5aebb376f94a33b39381696390631fd31abf199d4a ;;
        1)
            source=9837ea2793026e423b7b21385b01d342c08631976eba985de94c8e42921b86a7
            expected=24f614922ea5d36e81394a8913d5e6be52e793166860c16a9a98f7d72cea31de
            object=2d5435d0ea3b7f760aecef48378adcb51c39f9885dd96d3ed086deb4313351b9 ;;
        2)
            source=3a89179fbcde4e9677722e4b3d4535a84d1381dc11749d59ce69ab59b68f7ddb
            expected=708f00c36b52acffe779594b2b241e6647cbc519c215e70f52b9a6ab7bbc4fd7
            object=f7d775c50bd5faec51410496bcef1fe466c9be39f682481f1663760a0e0f7620 ;;
        3)
            source=e1f7ccde5f10ff6f79571709b976724072685696ba868f3844c50dbf897c20d1
            expected=e5e13f0893599b47cd41752058303c5a8a6d48e3297195951e915f2cf9fcf7a2
            object=6158fdaa8f955aadf0c8c47bcb63de875cdbac0443d0feb0393609c635d6a8dc ;;
    esac
    check "$n.hepta" "$source"
    timeout 30 "$SEED" <"$n.hepta" >"$n.tool"
    timeout 30 "$SECOND" <"$n.hepta" >"$n.replica"
    cmp "$n.tool" "$n.replica"
    rm "$n.replica"
    check "$n.tool" "$expected"
    chmod 500 "$n.tool"
    timeout 30 "./$n.tool" <ordinary.flat >"$n.o"
    check "$n.o" "$object"
done
