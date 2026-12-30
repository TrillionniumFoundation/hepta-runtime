#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Trusted copies only. Produces a relocatable private MCP installation.
set -euo pipefail
umask 077
PY=$(type -P python3.12)
[[ $PY == /* && -x $PY ]] || exit 1
export LC_ALL=C PATH=/usr/bin:/bin
[[ $# == 4 ]] || { echo "usage: kit.sh HEPTA LOCAL_BRIDGE HIA_CROSS NEW_DIRECTORY" >&2; exit 64; }
D=$(cd -- "$(dirname -- "$0")" && pwd -P)
H=$(realpath -e -- "$1")
B=$(realpath -e -- "$2")
X=$(realpath -e -- "$3")
mkdir -m 700 -- "$4"
cd -- "$4"
name=hia-cross-mcp-linux-x86_64
mkdir -m 700 -p "$name/tools"
cp "$B"/{server.py,client.py} .
cp "$D"/{server.patch,client.patch} .
cp "$D"/{book.json,USAGE.md} "$name/"
cp "$H/experiments/hia_x64_allocator/limits.py" "$name/"
cp "$H/tools/hia_agent_native_transport.py" "$name/tools/"
touch "$name/tools/__init__.py"
cp "$X" "$name/hia-cross"
sha256sum -c --strict --quiet <<'PINS'
fb340b9740e70dd454f0431f7b3fc4ec64597104ec595f11719b5c33a24b5ac1  server.py
8a7c90317076e7f172c04908e02506cb70118875e528cd48e21e33f61ef2f965  client.py
b3a67719c5d7c67bb0790e0fae164e26d20f3d31ef0c5580745708e880f5a4a9  client.patch
152c952afe5acf244ada5c7e1d40491ea52c9738ff6e711a68646bec51b3946b  server.patch
PINS
for part in client server; do
    patch --silent --fuzz=0 --batch -o "$name/$part.py" "$part.py" < "$part.patch"
done
(
    cd "$name"
    sha256sum --strict --quiet -c <<'PINS'
0509d9849004970579408c8db52c07ac2cabf01924055b1827ee94ee96213d60  hia-cross
625d218810ba852fd3f85c40a84252253ca7c5dbbe574333f1004452fe92eaf3  book.json
b7f87c3535c4d8de54df57b8ce8b5a0e2abcb21c2182ee2d09859fe4b11a1672  server.py
2463bf43efef36e8ac30127d8e60c6515a7d8bab28df53fa94bece51c17975ea  client.py
f44e1ad2bca8dc41041061dc075e94f9d4421b20d329438b5b9df031eb6d0c26  limits.py
86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4  tools/hia_agent_native_transport.py
PINS
    chmod 400 ./*.py tools/*.py book.json USAGE.md
    chmod 500 hia-cross
    sha256sum USAGE.md book.json client.py hia-cross limits.py server.py tools/*.py >SHA256SUMS
    sha256sum --check --strict --quiet SHA256SUMS
    "$PY" -IBS client.py describe >../catalog.json
)
tar --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - "$name" |
    xz -T1 -6 --check=crc64 > "$name.tar.xz"
sha256sum "$name.tar.xz" "$name/SHA256SUMS"
