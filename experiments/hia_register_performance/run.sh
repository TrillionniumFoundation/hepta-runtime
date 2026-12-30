#!/bin/bash
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Trusted x86-64 Linux, empty private work tree, no remote input or executable arguments via MCP.
set -euo pipefail
umask 077
export LC_ALL=C
D=$(dirname "$(realpath -e -- "$0")")
[[ $# == 3 && $(uname -m) == x86_64 && $(uname -s) == Linux ]]
CPU=$1
[[ $CPU =~ ^[0-9]+$ ]]
Z=$(realpath -e -- "$2")
P=/usr/bin/python3.12
RC=$(realpath -e -- "${RUSTC:-$(rustup which rustc)}")
LIB=$("$RC" --print sysroot)/lib/rustlib/src/rust/library
work=$(realpath -- "$3")
mkdir -m700 "$work"
export TMPDIR="$work/tmp"
mkdir -m700 "$TMPDIR"
# Supply E (Hepta), R (x64 checker), EXPS (runtime experiments), HIA and REG,
# B (installed ARM baseline MCP), SRC (its source), Q (paired source).
assemble() {
  "$Z" -IB "$D/emit.py" --home "$B" --baseline-source "$SRC" --paired-source "$Q" \
  --hepta-root "$E" --checker "$R" --experiments "$EXPS" --hia "$HIA" --reg "$REG" --work "$work" "$@"
}
assemble
orig="$PWD"
cd "$work"
sha256sum -c --strict --quiet "$D/objects.sha256"
{
  "$RC" -vV
  g++ -dumpfullversion
  clang++ --version
  ld.lld -v
  "$Z" -IB -c 'import platform,z3;print(platform.python_version(),z3.get_version_string())'
  lscpu | grep -E '^Model name:|^Thread\(s\) per core:' || true
  echo "CPU $CPU"
} > versions.txt
stdpath=()
target=$("$RC" --target=aarch64-unknown-linux-gnu --print target-libdir)
if ! compgen -G "$target/libcore-*.rlib" >/dev/null; then
  # Metadata only, from the installed compiler's own rust-src. No Cargo or network.
  mkdir -m700 armstd
  RUSTC_BOOTSTRAP=1 "$RC" --target=aarch64-unknown-linux-gnu -Cpanic=abort -Zalways-encode-mir \
    -Copt-level=3 --crate-name core --crate-type lib --edition=2024 --emit metadata \
    -o armstd/libcore.rmeta "$LIB/core/src/lib.rs"
  RUSTC_BOOTSTRAP=1 "$RC" --target=aarch64-unknown-linux-gnu -Cpanic=abort -Zalways-encode-mir \
    -Copt-level=3 --crate-name compiler_builtins --crate-type lib --edition=2024 --emit metadata \
    --extern core=armstd/libcore.rmeta --cfg 'feature="compiler-builtins"' -o armstd/libcompiler_builtins.rmeta \
    "$LIB/compiler-builtins/compiler-builtins/src/lib.rs"
  stdpath=(-L armstd)
fi
# Native, separate translation units. No LTO or assembler supplied by the caller.
for name in madd mask affine median dist credit route defer; do
  for mode in base reg; do
    objcopy --redefine-sym "$name=${mode}_$name" "x_${mode}_$name.o" "${mode}_$name.o"
  done
done
rustflags=(--edition=2021 --crate-type=lib -Cpanic=abort -Copt-level=3 -Ccodegen-units=1 --emit=obj)
cppflags=(-std=c++17 -O3 -fno-exceptions -fno-rtti -ffunction-sections -c)
"$RC" "${rustflags[@]}" -Ctarget-cpu=native "$D/strong.rs" -o x_rust.o
g++ "${cppflags[@]}" -march=native -DPREFIX=gcc_ "$D/strong.cpp" -o x_gcc.o
clang++ "${cppflags[@]}" -march=native -DPREFIX=clang_ "$D/strong.cpp" -o x_clang.o
"$RC" "${rustflags[@]}" --target=aarch64-unknown-linux-gnu -Ctarget-cpu=generic "${stdpath[@]}" "$D/strong.rs" -o a_rust.o
clang++ "${cppflags[@]}" --target=aarch64-unknown-linux-gnu -mcpu=generic -DPREFIX=clang_ "$D/strong.cpp" -o a_clang.o
seedflags=()
case "${CORPUS:-A}" in
  A) ;;
  B) seedflags=(-DSECOND_CORPUS) ;;
  *) exit 64 ;;
esac
g++ "${seedflags[@]}" -std=c++17 -O3 -march=native -fno-exceptions -fno-rtti -Wall -Wextra -Werror -c "$D/driver.cpp" -o driver.o
links=(-no-pie -Wl,-z,noexecstack)
g++ "${links[@]}" driver.o base_*.o reg_*.o x_rust.o x_gcc.o x_clang.o -o first
g++ "${links[@]}" driver.o x_clang.o x_gcc.o x_rust.o reg_*.o base_*.o -o second
ld.lld -m aarch64elf --no-undefined --fatal-warnings -e madd a_base_*.o a_clang.o a_rust.o -o arm_base
ld.lld -m aarch64elf --no-undefined --fatal-warnings -e madd a_reg_*.o a_clang.o a_rust.o -o arm_reg
chmod 400 arm_base arm_reg
sha256sum -c --strict --quiet "$D/objects.sha256"
"$P" -IB "$D/inspect_links.py" > links.json
for exe in first second; do taskset -c "$CPU" "./$exe" 0 > "$exe.train"; done
(cd "$orig"; assemble --calibrate)
for exe in first second; do
  taskset -c "$CPU" "./$exe" 1 > "$exe.test"
  { cat "$exe.train"; tail -n +2 "$exe.test"; } > "$exe.csv"
done
"$P" -IB "$D/stats.py" > stats.json
"$P" -IB "$D/report.py" > overview.json
cat overview.json
