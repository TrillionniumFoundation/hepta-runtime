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
sed '1s/selfhost$/selfhost_exec/' "$source_file" >stock.hepta
for name in stock mul shift lowbyte; do
    if [[ $name != stock ]]; then
        patch --batch --quiet --fuzz=0 -o "$name.hepta" "$source_file" < "$D/$name.patch"
    fi
    case "$name" in
        stock) expected=a5857cc57b3e398422dcf724c66fe742f7ec1b8a16cfbee0d282327c28eca2ed ;;
        mul) expected=0d61a2e644e6b90743fa9680c8d30150e6d617cc3ac888fac318026c443b32d0 ;;
        shift) expected=4cec96425b8e7a704ecc88227b5058b33ccf1acb6827fbb1d28134c641091139 ;;
        lowbyte) expected=3dca36153b2097a4f7f15f96f354e23b1364de6a6984821ed0e844fbc4ac2022 ;;
    esac
    timeout 30 "$SEED" <"$name.hepta" >"$name"
    timeout 30 "$SECOND" <"$name.hepta" >"$name.second"
    cmp "$name" "$name.second"
    check "$name" "$expected"
    chmod 500 "$name"
done
