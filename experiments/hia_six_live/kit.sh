#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin LC_ALL=C
[[ $# == 4 ]] || { echo 'usage: kit.sh LIVE_INSTALL MOBILE_REG MOBILE_CHECK_PY FRESH_DIR' >&2; exit 64; }
D=$(cd -- "$(dirname -- "$0")" && pwd -P)
P=$(realpath -e -- "$1")
M=$(realpath -e -- "$2")
C=$(realpath -e -- "$3")
mkdir -m 700 -- "$4"
cd -- "$4"
name=hia-six-live-linux-x86_64
mkdir -m 700 "$name" "$name/tools"
cd "$name"
for f in book.json limits.py hia-cross frontend wcheck arm_model.py arm_read.py coff.py fixtures.py \
         proofbook.py register_check.py x86_model.py example.json tools/__init__.py tools/hia_agent_native_transport.py; do
    cp "$P/$f" "$f"
done
cp "$M" mobile-reg
cp "$C" mobile_check.py
cp "$D/USAGE.md" .
for f in client server worker; do
    patch --batch --silent --fuzz=0 -o "$f.py" "$P/$f.py" "$D/$f.patch"
done
sha256sum --strict --check --quiet <<'PINS'
7f811cf376bffce31b96650e0a79a30208fbae874940a133d153e5bf9e9a28ca  server.py
28ad76d0864131cee882c4dec39e54b1c7633aa644980c4d3d7213239903b84b  client.py
dbee6fc85cc7513e7a4ae1730bef6c043c86a5c7f588e15e4003a85a3b1141c3  worker.py
032c33e75a4003130545c1768367eb5874cfaa223446fc5d581435ccd2bc3e62  mobile-reg
addc6977cc9f0679c1ec6b5851922b50c19381ddce781b2d7ccf4276e86cd23a  mobile_check.py
d3821bd6adf1bf7eb30236e6678a24f69c2ffc4b6053088f7dd970c676aefc75  arm_model.py
ce91349b5d7f3b46471d2d5b029ed81ad9c01629d1eb13236dc82b8a83fad7f9  arm_read.py
6560792406365bd3ba90977306a2659fa7a35a8453a7bd201e5c6e663ddacd1c  coff.py
738cf8e52e314bed1f1d388007bf3779954cafa55dc5e6c9b023b86839c7d516  fixtures.py
f9168f18f9f78a233fec648178f4a9d151c4ee6f8a5b52514c19ebab46597078  frontend
7912ad30c9f85510eaa1dbfd82ea13b03dbd2802e983d20486d9a97b513e91ce  proofbook.py
17ffdd6bac96b93e632b3a12e0daa7a3a3fb6cb59d256cc327a11460d6c1b8a8  register_check.py
2ae65ab66cea1f21f3256be362231fba8ee70684745fd9edc4e39e35b77948ae  wcheck
140610b56b3b8688c0e397064b8649d54eda504f8e44c0b70af5b476dce30ad5  x86_model.py
0509d9849004970579408c8db52c07ac2cabf01924055b1827ee94ee96213d60  hia-cross
625d218810ba852fd3f85c40a84252253ca7c5dbbe574333f1004452fe92eaf3  book.json
f44e1ad2bca8dc41041061dc075e94f9d4421b20d329438b5b9df031eb6d0c26  limits.py
86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4  tools/hia_agent_native_transport.py
PINS
[[ ! -s tools/__init__.py ]]
chmod 400 *.py *.json *.md tools/*.py
chmod 500 frontend wcheck hia-cross mobile-reg
sha256sum *.py *.json *.md tools/*.py frontend wcheck hia-cross mobile-reg > SHA256SUMS
sha256sum --strict --quiet --check SHA256SUMS
cd ..
tar --format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner --sort=name -cf - "$name" |
    xz -6 -T1 --check=crc64 >"$name.tar.xz"
sha256sum "$name.tar.xz" "$name/SHA256SUMS"
