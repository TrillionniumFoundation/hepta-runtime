# HIA R2 local Worker admission

The `hepta-hia` binary uses its own 12-tool stdio contract on Linux x86-64.
Its `src/mcp/hia_tool_catalog_local_r2_v1.json` must match the paired Hepta
catalog byte for byte. The shared Runtime, C703 build and retained owner
reader continue to use their existing contracts. A local R2 digest cannot
select a shared or historical contract.

Build the dedicated binary from the repository root. Use the installed
release directory and digest produced by the paired release tools. The
release digest is distinct from the catalog and policy digests.

```sh
cargo +1.95.0 build --locked --all-features --release --bin hepta-hia
target/release/hepta-hia --root "$INSTALL" --sha256 "$RELEASE_SHA256" --profile direct
```

Verify a complete MCP tools/list response, including all input and output
schemas, with `python3 -IB deploy/verify_hia_r2_catalog.py listing.json`.
The existing shared-server checker remains specific to the shared profiles.
Use `hia_slot_status` to observe a slot after reconnecting. Reuse the original
request key to recover the retained observation, or use a new key to read
the current version. A changed slot with the same key is a conflict.
Typed delivery has no live slot.

## Reproduction

Use the candidate checkout as RUNTIME, [the R2 Hepta checkout](https://github.com/TrillionniumFoundation/Hepta/tree/08ea279d79cdb5231cc3c2cc7798abe6fb8d590c) as HEPTA, the extracted Linux distribution as RELEASE, and the R2 flat compiler (r2.bin from the bridge) as COMPILER. The commands below run from this directory. Use absolute paths and fresh private output directories. The build needs Python 3.12 with the Hepta requirements. The Worker additionally needs the Linux prerequisites in the distribution README.

```sh
python3 -B rebuild.py --release "$RELEASE" --runtime "$RUNTIME/hia" --compiler "$COMPILER" --hepta "$HEPTA" --out "$OUT/build"
PIN=$(python3 -B setup_trial.py --release "$RELEASE" --hepta "$HEPTA" --compiler "$COMPILER" --out "$OUT/trial" --exercise)
python3 -I -B serve.py --release "$RELEASE" --root "$OUT/trial/install" --profile direct --policy "$OUT/trial/policy" --policy-sha256 "$PIN"
```

The optional --exercise uses a newly created local slot, tests selection and rollback, then checks retained and fresh status after restart. Without it, enrollment checks all nine combinations using only manifest discovery and reading. The CLI emits a binding digest for the operator. Keep it separate from agent input. Use direct, selfhost or typed for --profile. Each new install needs its own enrollment because local paths enter the typed backend identity and discovery data. The endpoint accepts the 2025-03-26 MCP initialization format. A release change requires a new installation and a new binding. A trusted operator owns the source, directory and release. Hash agreement alone does not authenticate a publisher.

## Scope

- rebuild.py reconstructs four native gateway images and two HIA configuration variants. The latter are compared independently on existing fixtures. The isolated endpoint uses the generated HIA policy on real Worker observations. It does not parse a shared daemon configuration or replace the public process.
- The ABI starts with HIR2CFG1 followed by the raw 32-byte release, catalog and Worker digests, one profile byte, and the raw backend and stable guidance digests. Exactly 169 bytes are accepted. The HIA function returns 1 for direct, 2 for selfhost, 3 for typed or 0 for a mismatch.
- The stable observation excludes ephemeral handles and retains the installation, profile declarations, content digests of resources, and startup guidance. Selection must match before and after discovery. Sessions already started retain their original Worker. Enroll again on a different installation. A single administrator must serialize enrollment and changes to the active installation.
- migrate_host.py --from pre-native-jobs-array is an explicit conversion for a standalone HostConfig array in the earlier schema. It inserts the absent optional native_jobs value at the front. It does not infer versions, read live settings or modify hosts. Validate the migrated JSON with the current consumer.
- The release still uses its Rust endpoint and Python service. The local gateway uses HIA for contract classification, tool selection, request framing and response checks. A successful local launch cannot establish that a different deployed server supports any new tool.
