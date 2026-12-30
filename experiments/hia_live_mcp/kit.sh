#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Trusted working copies required. All input command identities are checked.
set -euo pipefail
umask 077
[[ $# == 4 ]] || { echo "usage: kit.sh HEPTA RUNTIME HIA_DUAL_KIT NEW_DIRECTORY" >&2; exit 64; }
D=$(cd -- "$(dirname -- "$0")" && pwd -P)
H=$(realpath -e -- "$1")
R=$(realpath -e -- "$2")
B=$(realpath -e -- "$3")
X="$R/experiments/hia_cross_mcp"
check() {
    local got
    got=$(sha256sum <"$1")
    [[ ${got%% *} == "$2" ]] || { echo "unexpected $1" >&2; exit 1; }
}
check "$B/hia" 3c42ef1cbe7065941bef0e3d1c395686ee6dec2ed2c640f4b111f509203e8c4f
check "$B/hia-cross" 0509d9849004970579408c8db52c07ac2cabf01924055b1827ee94ee96213d60
check "$B/targets/frontend.hepta" 9597f36505d8bf54fd6d6ee72445d00068ccfa85a297da30b74fa5e632ef1867
check "$H/experiments/hia_win64_checked_register/check.hepta" 2a301ba35abacf3e4c1405357e55a882c53197ef16cbf6e2af6d1b8b82f37ae3
mkdir -m700 -- "$4"
cd -- "$4"
bash "$X/kit.sh" "$H" "$R/experiments/hia_local_bridge" "$B/hia-cross" base
export LC_ALL=C PATH=/usr/bin:/bin
parent=base/hia-cross-mcp-linux-x86_64
name=hia-live-mcp-linux-x86_64
mkdir -m700 "$name"
cp -r "$parent"/{book.json,limits.py,tools,hia-cross} "$name/"
for f in server client; do
    patch -s --batch --fuzz=0 -o "$name/$f.py" "$parent/$f.py" <"$D/$f.patch"
done
cd "$name"
cp "$D"/{worker.py,example.json,USAGE.md} .
cp "$X"/{proofbook.py,x86_model.py,arm_model.py} .
cp "$H"/experiments/{hia_win64_coff/{fixtures,coff},hia_register_x64/register_check,hia_register_arm64/arm_read}.py .
sed '1s/ pipeline_native$/ selfhost_exec/' "$B/targets/frontend.hepta" |
    timeout 90 env -i PATH='' LC_ALL=C "$B/hia" >frontend
timeout 90 env -i PATH='' LC_ALL=C "$B/hia" < "$H/experiments/hia_win64_checked_register/check.hepta" > wcheck
sha256sum --strict --quiet --check <<'PINS'
d3821bd6adf1bf7eb30236e6678a24f69c2ffc4b6053088f7dd970c676aefc75  arm_model.py
ce91349b5d7f3b46471d2d5b029ed81ad9c01629d1eb13236dc82b8a83fad7f9  arm_read.py
6560792406365bd3ba90977306a2659fa7a35a8453a7bd201e5c6e663ddacd1c  coff.py
738cf8e52e314bed1f1d388007bf3779954cafa55dc5e6c9b023b86839c7d516  fixtures.py
f9168f18f9f78a233fec648178f4a9d151c4ee6f8a5b52514c19ebab46597078  frontend
7912ad30c9f85510eaa1dbfd82ea13b03dbd2802e983d20486d9a97b513e91ce  proofbook.py
17ffdd6bac96b93e632b3a12e0daa7a3a3fb6cb59d256cc327a11460d6c1b8a8  register_check.py
2ae65ab66cea1f21f3256be362231fba8ee70684745fd9edc4e39e35b77948ae  wcheck
ae3b4e3ace1d92d6b10b7657dee29a1cd2539dfc0a8ec928b38a2850231ccf6c  worker.py
140610b56b3b8688c0e397064b8649d54eda504f8e44c0b70af5b476dce30ad5  x86_model.py
e283e057eafe84f3080e2e83588885926d20312a80e3ba156acaf281df9c6292  server.py
e1531f589e28da49613bdf31c352750ebbde5aad91908e22b52c404e7e3d9998  client.py
PINS
chmod 700 tools
chmod 500 frontend wcheck hia-cross
chmod 400 *.py *.json *.md tools/*.py
sha256sum *.py *.json *.md tools/*.py frontend wcheck hia-cross > SHA256SUMS
sha256sum --strict --quiet -c SHA256SUMS
cd ..
tar --format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner --sort=name -cf - "$name" |
    xz -6 -T1 --check=crc64 >"$name.tar.xz"
wc -c "$name.tar.xz"
sha256sum "$name.tar.xz" "$name/SHA256SUMS"
