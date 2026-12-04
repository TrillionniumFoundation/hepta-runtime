# Linux hardware acquisition in HIA

This independent component implements the Linux filesystem acquisition used by
the original `hardware_snapshot` helper in `src/mcp/runtime/inspect.rs` at
`f5803986290b347638477b0711f96c8fa144302e`. It emits complete binary observations;
it does not yet replace the public JSON renderer or register a public route.

The HIA source owns every requested path, directory filter, ordering rule,
read retry, status decision and observation record. `kernel.S` transports only
the requested read-only Linux syscalls. The shipped component uses no Python,
Rust, libc, dynamic loader, subprocess or shell. Python is used to author the
HIA source and run the reference tests, never to interpret production input.

The exact authored source is `native/host_hardware_linux_collect.hepta`.
`REPRODUCTION.json` is the unmodified author receipt, including complete source
hashes, original helper inverse-AST proofs and compiler budget counts. The
module has 29 functions, 535 blocks and 2,508 operations; the existing limits
of 128 functions, 1,536 blocks and 8,192 operations are unchanged.

## Protocol and original behavior

The request is exactly 32 bytes: `HHSQ0001` followed by three little-endian
u64 words `56, 0, 0`. Malformed requests are refused before host sampling.
The result starts with `HHSF0001` and eight u64 header words: magic, total byte
length, record count, realtime seconds, realtime nanoseconds and three zeros.
Each record has six u64 words: extent, kind, status, path length, data length
and zero. Complete path and data bytes follow. A failed read has status one
and empty data. Successful empty files remain distinguishable from failures.

The acquisition includes uname; DMI board, product and BIOS; platform profile;
CPU and memory text; all original hwmon patterns; GPU vendor gating and
attributes; power supplies; firmware and legacy power limits; accelerator
paths; and Thunderbolt fields. Directory names retain the original lexical
ordering. Files are read to EOF across multiple chunks. No observed field is
cut to fit. The component explicitly refuses resource exhaustion; it does not
return a successful partial snapshot. Its current independent working buffers
are documented by the author's constants; this milestone does not claim full
public resource-domain equivalence.

The GPU source includes the original glob's final `device` path-existence
check. That check was added after an actual native comparison exposed an
extra vendor read for a card connector whose `device` path was absent. The
failed original source, ELF and two failing cases remain separate evidence.

## Reproduce against the admitted compiler

The current component build admits the exact original D2c source, profile,
cold receipt, original reader and native images. It uses an already qualified
cold compiler and does not start another cold build. All inputs, compiler
manifests and complete output bytes are checked before and after compilation.

```sh
python3.14 -I -S -B authoring/host_status_linux/build.py \
  --profile-root "$profile_root" \
  --hepta "$hepta_source" \
  --cold-receipt "$cold_receipt" \
  --output "$new_empty_output"
```

The build receipt supplies the complete ELF and source identities for the
controls. Use the actual receipt's SHA256; do not preselect a future binary
hash or change a receipt to match a different output.

```sh
python3.14 -I -S -B tests/hia_native/host_hardware_linux.py \
  --build-receipt "$build_receipt" --build-sha256 "$build_sha256" \
  --source-root "$source_root" --elf-sha256 "$elf_sha256" \
  --output "$new_live_evidence"

python3.14 -I -S -B tests/hia_native/host_hardware_linux_fixtures.py \
  --native-driver tests/hia_native/host_hardware_linux.py \
  --native-driver-sha256 "$native_driver_sha256" \
  --build-receipt "$build_receipt" --build-sha256 "$build_sha256" \
  --source-root "$source_root" --elf-sha256 "$elf_sha256" \
  --reference-source "$original_inspect_rs" \
  --output "$new_fixture_evidence"
```

The original reference source must match the frozen source hash embedded in
the test. Fixtures run in private user/mount namespaces with the same UID and
GID, all capabilities dropped, a read-only original root and only their own
output directory writable. They do not change host configuration or require
sudo. The original 20-second native deadline is retained.

The observer traces only children it creates. At each child's initial exec
trap it opens the actual `/proc/<own-child>/exe`, reads all bytes and compares
the complete image to the original producer. A verified real procfs descriptor
remains available when fixtures replace `/proc`; fake fixture files cannot
stand in for the executed-image proof.

## Qualification scope

`tests/data/hia_host_status_linux/acquisition-milestone-20261204.json` binds the
original red and corrected green evidence. The corrected native component
passed all ten original fixed-fixture acquisition comparisons and all eight
live/malformed-request controls. Every case retains the actual executable
identity, complete observations and original read log.

This is acquisition-only evidence. JSON rendering, binary64 conversion,
Darwin, the configured-host bridge, the public MCP route and the complete
runtime remain unqualified by this milestone. No catalog match or registered
selector is counted as a functional pass. Selectors 56 through 61 are reserved
for the six host/status routes; this component consumes no shared globals or
PN allocation and changes no existing public route.
