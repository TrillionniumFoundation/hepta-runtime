#!/bin/sh
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Use already-built exact locked dependencies from a verified Runtime checkout.
# Does not run Cargo, install packages, or write its target/dependency cache.
set -eu
if [ "$#" -ne 3 ]; then echo 'usage: build_sidecar.sh ABS_RUSTC ABS_EXISTING_DEPS ABS_NEW_OUTPUT' >&2; exit 2; fi
rustc="$1"; deps="$2"; output="$3"
case "$rustc:$deps:$output" in /*:/*:/*) ;; *) echo 'explicit absolute paths required' >&2; exit 2;; esac
test ! -e "$output"
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
"$rustc" --version | grep -F 'rustc 1.95.0 ' >/dev/null
test "$(sha256sum "$deps/librmcp-35f4b228681a76cc.rlib" | cut -d' ' -f1)" = "8c6301f2cedee9a4bc94e94970692411b48ff896d1305660b7e9a6422a20f837"
test "$(sha256sum "$deps/libserde_json-8849f628d43092a6.rlib" | cut -d' ' -f1)" = "69ab976acb4755c64d32af3aaf746fef6833f2a074b3bbed7da7ba3a435c2ff0"
test "$(sha256sum "$deps/libserde-118c52b665721634.rlib" | cut -d' ' -f1)" = "010dc6b74970cf383bd423ffcad94d8c6890c0ea86a7e4a931fe2193bd9fa84f"
test "$(sha256sum "$deps/libtokio-8ddd94a292654f51.rlib" | cut -d' ' -f1)" = "5638646a5c82d0449799eafac63746087b6caa230b8768c2d7d08f2e55423bdc"
test "$(sha256sum "$deps/libanyhow-38211d515087f84c.rlib" | cut -d' ' -f1)" = "430abcbf69e2358414be739f94d6b3019f528cd2b0fc1be3115d77004a723695"
test "$(sha256sum "$deps/libsha2-cdca4d27bf5ce334.rlib" | cut -d' ' -f1)" = "0c90e5d3d6f7ea6b81efe6af5df4e64e4087ba1695083fa314e6af55d2ba7992"
test "$(sha256sum "$deps/liblibc-d3c3e551cdabc514.rlib" | cut -d' ' -f1)" = "5e57855801ad3e8a9a91fe428ae9082fbb86e30f0359c52a88dd37e235b9ca99"
test "$(sha256sum "$deps/libbase64-422048b830120345.rlib" | cut -d' ' -f1)" = "e46c227fbccef4d92e5d0806a11edf3e9f643ecaf171111c98c6bdec448e5e7f"
"$rustc" --edition=2024 "$here/sidecar.rs" -L "dependency=$deps" \
 --extern "rmcp=$deps/librmcp-35f4b228681a76cc.rlib" \
 --extern "serde_json=$deps/libserde_json-8849f628d43092a6.rlib" \
 --extern "serde=$deps/libserde-118c52b665721634.rlib" \
 --extern "tokio=$deps/libtokio-8ddd94a292654f51.rlib" \
 --extern "anyhow=$deps/libanyhow-38211d515087f84c.rlib" \
 --extern "sha2=$deps/libsha2-cdca4d27bf5ce334.rlib" \
 --extern "libc=$deps/liblibc-d3c3e551cdabc514.rlib" \
 --extern "base64=$deps/libbase64-422048b830120345.rlib" -C debuginfo=0 -o "$output"
