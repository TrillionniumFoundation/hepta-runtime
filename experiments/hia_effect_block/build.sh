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
PARENT=$(realpath -e -- "$3")
SRC=$(realpath -e -- "$4/hia/native/text_result_constructor.hepta")
mkdir -m700 "$5"
cd "$5"
check() {
    local got
    got=$(sha256sum <"$1")
    [[ "$got" == "$2  -" ]] || { printf 'different %s\n' "$1" >&2; exit 1; }
}
check "$SEED" 5bc24e4c9d15015e0d18a2395b8eb04381cc5c096b205a9cee50da2e3166c8fe
check "$SECOND" e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9
check "$SRC" 785315acd60821313e4683df67e0b83c59c572d798ad3849efaa3108a9e36d58
timeout 30 "$SECOND" < "$SRC" > ordinary.flat
check ordinary.flat 340f351f29a5c1608189e56d85bdaf069bec50a0120f3b737105ef1e4cc310e0
sed '1s/ [^ ]*$/ selfhost_elf/' "$SRC" | timeout 30 "$SECOND" > ordinary.o
check ordinary.o bdfb7d1e00f40f8cab0ad4bbab7fee4bd703daf23f74d8b5ed97f9a32157d47a
cp "$D/0.hepta" .
for n in 1 2; do
    patch --batch --quiet --fuzz=0 -o "$n.hepta" 0.hepta <"$D/$n.patch"
done
for n in 0 1 2 existing; do
    case "$n" in
        0)
            source=1d594c6b6f0d812c083de00a3ea36fd2d75b8bb1dd89b87ae5f7709acef1bafd
            expected=7528dd12c23c45c85721c7f28eee971471508c383e6e4453044d64905646e84c
            object=b596b46459b2d07475cb1e57b028533b44c518ee1624570ae032d626a8cff857 ;;
        1)
            source=360537b417550765e1d3eabee55ccca6659fc293ef1c5947189dc5a797fc6edb
            expected=28253cc7466321990a10d5b7d28be4794eab3fda94383396546db8cf9e7b2c89
            object=ddc55eb2f442d793217ed84ea5c4043eaa210c8b527dd94fb80ea5a306a28e2d ;;
        2)
            source=da939bb05832b69b0498070c7353ce11ac7b1b9ba715cef42803304df64cd2b9
            expected=c2fe74002405bb5a39e75e001f13b8fa5c8db01885468fd2d20c0c6f52e08b8e
            object=f71d06a4d0f9a413f2851f3a846303fa9f6f8cfe0dcea2bb3ff19e53ba6d997a ;;
        existing)
            cp "$PARENT/private.hepta" existing.hepta
            source=39c7f8d918e96dff28027583bb1540e8a9605589a08303eceef1f25064445610
            expected=be808871927d2560aec2a7e79223189149ad30ee9e01cfff9afb0dc760e3b280
            object=a07d2caadfe2c53b1844f5bd2fd53a63229f838894f7f1f9af6926a2394196f9 ;;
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
mv existing.tool existing.stage
