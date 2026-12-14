# Owned-buffer HIA application observer

This development observer executes compiler-produced x86-64 ELF shared objects
through the original three-buffer `f0` ABI. It supplies guarded input, output and
workspace buffers and records complete return values and mutable buffers.
Source-map orchestration uses this profile for HIA allocation, borrowing,
component calls and cleanup.

## Completed original-reference gate

The published portable recipe was actually run. It compiled three unchanged
official Hepta witnesses with the explicitly pinned development B3, linked each
object through the closed `calloc`/`free` interface, and compared the new
observer with the original child and the official Core VM.

| Original witness | Required behavior |
| --- | --- |
| new-2097169 | Allocate and release a buffer larger than 2 MiB |
| try-failure-9223372036854775808 | Preserve the original fallible-allocation result |
| move-nested-loan-and-drop | Preserve move, loan completion and owner release |

The authoritative gate has **3 complete official VM observations, 3 original
native child calls and 3 new application-observer calls**. Return values and
complete output/workspace buffers agree. The original `Machine.report` ledger
validator executes with its unmodified source dependencies.

Observer source: **10,890 bytes**, SHA-256
`03d6360adecde088d4bfb267bd9f98ba9c466dfc58c7b50cebf43803b9257b75`.
The complete report is **27,184 bytes**, SHA-256
`210c4c6e6aac429dc795c9a0887eeb44d1489edc648c7fc1a83e28d03b2d7ac4`.
The lossless archive contains **85 files**: source, admitted Core, VM reports,
native objects/shared images, complete compiler and application buffers,
invocation requests and original receipts.

`ATTEMPTS.json` retains earlier missing-input failures and the remote launch
with unknown historical outcome. That original launch is fenced against future
replay, with its unknown history preserved. An earlier successful local run
lost its transient raw files and contributes zero to the authoritative counts.
All published evidence comes from the fresh portable run.

## ABI and observation profile

The request format is `linked-x86-64-owned-application-v1`. It supplies explicit
image/input paths and SHA-256 identities, output/workspace capacities, and both
mutable-buffer destinations. The native entry receives three pointer/length
pairs and returns a zero-extended u32 in the original u64 observation slot.

The observer checks ELF64 little-endian x86-64 ET_DYN, zero entry, the sole
exported `f0`, closed allocator imports, immediate binding, RELRO and a
non-executable stack. It rejects an interpreter, writable/executable load
segments, dynamic initialization/finalization and loader search paths. Its
backing ELF bytes are sealed before loading. The allocator dependency is
`libc.so.6`.

Input is read-only and inaccessible pages surround the exposed buffers. Limits
are 16 MiB input, 64 MiB output, 32 MiB workspace, 256 MiB address space, an
8 MiB stack and ten seconds CPU. The linked image retains its explicit libc
dependency. These application limits leave the compiler's original one-MiB
guards unchanged.

Scope is the fixed compiler-produced image family and this tested ABI.
Public-route registration, production loading, whole-runtime replacement and
old-stack removal remain unqualified. Compiler and installed-product
qualification require their own complete gates.

## Reproduction

Use the **56 original Hepta files** in `OFFICIAL_INPUTS.json`, from commit
`09b54a915d22d268cb8912600b91783923da9c87`, with exact Git and SHA-256 identities.
Six original imports supplement the earlier 50-file overlay so the original
VM report and ledger selection execute. No VM implementation or compiler
guard is changed.

Supply development B3 explicitly: **646,696 bytes**, SHA-256
`6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.
The host is Linux x86-64 with the original `ld`, `readelf` and libc boundary.
Use isolated Python without bytecode writes or optimization and a fresh output
directory:

~~~sh
python3 -I -B qualify_observer.py \
  --hepta "$HEPTA09_OVERLAY" --compiler "$B3" --output "$FRESH_OUTPUT"
~~~

The recipe verifies declared source bytes before and after execution and
rejects undeclared loaded Hepta inputs. The compiler child and reference
programs remain unchanged. `COMMAND.json` and the archive retain the actual
portable invocation and complete observations.
