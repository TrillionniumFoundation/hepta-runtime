#!/usr/bin/env bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Only the two fixed, disassembled arithmetic objects are linked.
set -euo pipefail
umask 077
D=$(cd -- "$(dirname -- "$0")" && pwd -P)
O=$(realpath -e -- "$1")
mkdir -m700 -- "$2"
cd -- "$2"
cp "$O"/{aarch64,x86_64}-unknown-linux-gnu.o .
sha256sum --check --strict <<'END'
3d9e7caf94fb867e2063dc5dffaabcfbd430afef63f54b46928d599ec670a013  aarch64-unknown-linux-gnu.o
2d85dc9b47e90148ddfd4ba8ed1b803352aafda97178b0145cf8755ee7940fc4  x86_64-unknown-linux-gnu.o
END
clang-21 -std=c11 -O2 "$D/check.c" x86_64-unknown-linux-gnu.o -o native
timeout 12 ./native
clang-21 --target=aarch64-linux-gnu -std=c11 -O2 -ffreestanding -DBARE_TEST \
    -fno-stack-protector -c "$D/check.c" -o check.o
clang-21 --target=aarch64-linux-gnu -c "$D/start.S" -o start.o
ld.lld -static -o arm start.o check.o aarch64-unknown-linux-gnu.o
timeout 12 qemu-aarch64 ./arm
echo "AArch64 arithmetic checks passed"
