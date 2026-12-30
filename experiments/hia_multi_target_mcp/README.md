# One HIA source to five explicit object targets through MCP

This standalone Linux x86-64 stdio process accepts a single HIA scalar
function and a list of target requests. It invokes the existing pinned
HIA assemblers and returns complete relocatable objects in request order.
There is no slot API, network discovery, linking, code execution or
deployment. It does not register tools with production Runtime.

## Agent workflow

1. Call `hia_portable_describe` with `{}`. Inspect the live CLI description,
   the narrower MCP limits and the five profiles. Pass its `example` object
   directly to `hia_portable_assemble` to assemble [mix.hepta](mix.hepta)
   for all five targets.
2. Keep one `source` string and supply one to five distinct entries in
   `targets`. No target is inferred. A device declaration is optional.
   The following example selects two mobile objects from the same source
   by replacing the discovered example's `targets` field.

~~~json
[
  {
    "target": "aarch64-linux-android",
    "device": {"architecture": "aarch64", "platform": "android", "object_format": "ELF64"}
  },
  {
    "target": "arm64-apple-ios16.0",
    "device": {"architecture": "aarch64", "platform": "iphoneos", "object_format": "Mach-O", "os_major": 16}
  }
]
~~~

3. On success, check the source and toolchain hashes, ordered target names
   and each emitter identity. Decode each `bytes_hex` and verify `size` and
   `sha256`. The manifest also includes the emitted text range's length
   and digest. Any failed target withholds the entire object list.
   [tools.json](tools.json) defines the two request and response schemas.

| Target | Architecture | Platform | Output | Declared OS check |
|---|---|---|---|---|
| x86_64-unknown-linux-gnu | x86_64 | linux-gnu | ELF64 | Omit os_major |
| aarch64-unknown-linux-gnu | aarch64 | linux-gnu | ELF64 | Omit os_major |
| aarch64-linux-android | aarch64 | android | ELF64 | Omit os_major |
| arm64-apple-macos13 | aarch64 | macos | Mach-O | 13 or later |
| arm64-apple-ios16.0 | aarch64 | iphoneos | Mach-O | 16 or later, device only |

A matching declaration means only that the supplied fields agree with the
requested profile. These claims are unverified. `device_verified` remains
false and `deployability` stays `unknown`. The ARM64 Linux and Android
integer leaf objects can have identical bytes. Their selected target labels
must stay attached to each result. Apple objects carry distinct platform
and minimum OS fields. Application ABI, OS libraries, SDK linking, Android
API level, packaging, signing and permission to launch require separate work.

## Boundaries

[subset.rs](subset.rs) checks a strict common spelling of HIA v1/v2
Core v8 before handing the original ASCII bytes to the assembler.
Use one explicit function export, one pure block, zero to six arguments
and one return of the same u8, u32 or u64 type. Only canonical decimal
constants and wrapping add, subtract and multiply are supported. Include
the final newline. Limits are 128 bytes per identifier, 64 operations,
4096 source bytes and 4096 bytes per object. Each backend can still refuse.
[object.rs](object.rs) checks the expected object layout, architecture,
export, text extent and Apple build metadata. It provides no instruction
equivalence proof or performance estimate.

[server.rs](server.rs) uses Rust rmcp 3.9. [backend.rs](backend.rs) keeps
the pinned four-file CLI in a private directory and serializes calls.
Only a target constant or `--describe` is passed to the wrapper. Source
bytes go on stdin. The wrapper uses Bash and fixed HIA stages, with
temporary files in the session scratch directory. Every call has a 45 s
backend timeout. Per-process limits cover six CPU seconds, 128 MiB virtual
memory, 1 MiB regular files, 64 descriptors and no core dumps. These are
per-process limits, with no aggregate isolation of descendants. Use trusted
local tools, reviewed inputs and an exclusive private workspace. Digests
identify files without authenticating their publisher.

## Replay

Use Rust 1.95.0, Python 3.12 with jsonschema, Bash, GNU coreutils and
`/usr/bin/prlimit` on Linux x86-64. Clear any `HEPTA_HIA_*` selectors.

- Set `RUNTIME` to this Runtime source and `DEPS` to the absolute
  `target/debug/deps` from a clean default
  `cargo build --locked --bin hepta-runtime` with matching fingerprints.
  Replay compiles only the standalone server against these dependencies.
- Set `HEPTA` to [Hepta 13127fd](https://github.com/TrillionniumFoundation/Hepta/commit/13127fddfeb53bae9c595f2df8f5b1cc92237fd9).
  Set `BIN` to the private `bin` directory from its
  [portable assembly build](https://github.com/TrillionniumFoundation/Hepta/tree/13127fddfeb53bae9c595f2df8f5b1cc92237fd9/experiments/hia_portable_assembly)
  or the matching reviewed Linux x86-64 trial package. Both must match
  [files.sha256](files.sha256).

From this directory, run the following.

~~~sh
set -eu
umask 077
work=$(mktemp -d)
python3 -IB replay.py --hepta-root "$HEPTA" --runtime-root "$RUNTIME" \
  --deps "$DEPS" --bin "$BIN" --work "$work/run" > "$work/report.json"
diff -u observed.json "$work/report.json"
~~~

The resulting MCP command is `$work/run/session/server` without arguments.
Python is used for the build and replay. The endpoint requires no Python
process. Use a single client with the trusted session directory intact.

## Evidence

[replay.py](replay.py) used Hepta's real MCP stdio client and a freshly
built server. [observed.json](observed.json) records 88 JSON-RPC requests,
137 objects matching direct CLI bytes, including 110 matching the pinned
corpus across 11 functions, both source versions and all five targets.
Independent replays with the source-built tools and the packaged tools
returned byte-identical reports. The trial archive tested here has SHA-256
`945b79258825998d251d93aeb6d94a747030b7f9898d62772f6010a353a94a4f`.
Replay also checked an edited constant, a 64-operation chain, reordered targets
and recovery after refusal. All five matching declarations were accepted
and all 20 cross-profile pairings were refused.

There were 18 protocol errors, 18 additional typed refusals and zero
partial objects on failure. For a concrete late refusal, the x86-64
assembler accepted the export `main` alone. In a multi-target request the
ARM64 Linux backend refused that reserved symbol. The response withheld
the earlier x86-64 object. No emitted product was loaded or executed, and
no physical device was queried.
