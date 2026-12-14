# Native network result policy: development component

This directory implements the complete bounded result policy from
`src/mcp/runtime/inspection_result.rs` at Runtime commit
`d9f443d67f24b74e30ed2d16e43dfd6e0893cd81` as executable HIA. The public
`network_inspect` route remains **unregistered**, Python host collection remains
**open**, and the compiler used here is **development-only**. No installation,
production activation, whole-runtime replacement or old-stack removal is qualified.

## Original behavior retained

Input is a complete compact canonical JSON Value from the existing native Value
owner, not arbitrary unvalidated JSON. The component measures original pretty
JSON and its actual rmcp 3.9 SDK envelope. If it fits, it returns identical pretty
JSON; otherwise it measures and returns the complete compact Value if that fits.
If neither fits, it returns the original error:

> network_inspect result exceeds the native SDK byte limit; no fields were truncated; no automatic retry

The maximum is unchanged at 1,048,576 bytes. No fields or UTF-8 bytes are cut.
Envelope measurement includes `resultType: "complete"`, outer JSON escaping and
the 79-byte empty success envelope. The author imports pinned `load`, `get`,
`put` primitives from `native/public_read_transport_result.hepta`, verifies the
composition and preserves imported inverse AST. Original compiler limits of
128 functions, 1,536 blocks and 8,192 operations remain unchanged. Generated HIA
uses 9 functions, 106 blocks and 692 operations.

## Application ABI

The existing six-argument borrowed-buffer ABI receives input pointer/length,
output pointer/capacity and workspace pointer/capacity. All words below are
unsigned little-endian 64-bit integers.

| Input offset | Meaning |
| --- | --- |
| 0 | Eight bytes `NINJQ001` |
| 8 | Version 1 |
| 16 | Requested SDK limit, at most 1,048,576 |
| 24 | Complete compact JSON length |
| 32 | Complete JSON bytes |

Return 32 writes `HRCFGM01` followed by status (0 result, 1 original error), zero,
text length, then text at offset 32. The remaining output tail is unchanged.
Invalid magic/version/length/limit returns `0xffffffff`; output capacity below
32 returns `0xfffffffe`. A valid request requires 64 workspace bytes. Growth
returns `0xffffffd0` and writes `HGRWS002`, kind (1 workspace, 2 output), exact
required bytes and zero; its remaining output tail is unchanged.

## Reproduce

Use Linux x86-64, Python 3.11+, Rust 1.95.0 and the existing Hepta source tools.
The pinned HIA compiler source is 475,486 bytes, SHA-256
`0970f0d5fecf96f0e8fd206ff269202705760fcd8a484cde2776527b19435df2`.
Output directories must be fresh.

```sh
python3 -I -B hia/authoring/public_network_inspect_v1/build_oracle.py \
  --runtime /path/to/runtime \
  --cargo /path/to/cargo \
  --output /path/to/fresh-rust-oracle

python3 -I -B hia/authoring/public_network_inspect_v1/build_development.py \
  --runtime /path/to/runtime \
  --hepta /path/to/hepta \
  --oracle /path/to/fresh-rust-oracle \
  --output /path/to/fresh-component-replay
```

Oracle build is offline by default; `--allow-download` permits missing locked
dependencies to be downloaded. The complete original Rust owner and tests are
copied unchanged, appending only a diagnostic wrapper for the private limit.
All resolved dependencies retain the original Runtime lock's exact name, version
and checksum. Actual rmcp 3.9.0 and serde_json 1.0.151 generate the reference.
Seven original tests pass; one remains ignored because it needs an explicitly
provided private sample.

The development script reproduces both generated HIA and composition bytes,
builds a fresh explicit B0 seed, then executes native B1/B2/B3 self-compilations.
B3 starts with nonzero workspace. All three images are 646,696 bytes, SHA-256
`6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.
B3 compiles the component to 52,634 bytes, SHA-256
`c936c3ef04f02db63b323468e9b471e5e41ec287bc2ae82396d318ad85a3ec9f`.
The explicit Python seed boundary remains development-only. This does not admit
another production compiler or qualify the full cold profile.

The original compiler observer retains its 1 MiB input ceiling. The complete
4.7 MiB application refusal fixture uses the separate `application_probe.py`:
16 MiB application input, original fixed ABI, read-only source, guard pages,
sealed RX code, 1 MiB output/workspace ceilings, 256 MiB address-space limit and
10-second CPU limit. Original compiler source and profile limits are unchanged.

## Actual observations

| Check | Count |
| --- | ---: |
| Native calls | 244 |
| Full result compared with original Rust | 229 |
| Pretty / compact / original refusal | 102 / 22 / 105 |
| Invalid header, short output and growth controls | 15 |

Cases cover nested Values, Unicode, control bytes, floats, escaping, seeded
random inputs, the original dense 13,000-route fixture, exact compact-envelope
boundaries, public 1 MiB boundary minus one/exact/plus one, and a complete
4,718,640-byte oversized application request. Every comparison checks all result
bytes, unchanged source and unchanged output tail. ABI controls use nonzero
buffers and compare exact refusal/growth bytes.

The receipts bind the original reference, source, drivers, compiler generations,
component image and per-case results. `raw-evidence-inventory.json` pins all raw
request/output/workspace/observation files retained at the replay location.
`diagnostic-history.json` preserves the earlier incorrect B0 loader-format
refusal and the compiler observer's oversized-application-input refusal as
failed diagnostics. The generation composition's `native_executed` remains
false: generation alone never grants execution qualification.

## Remaining route work

Configured-host ownership, typed parameters, platform selection, fixed read-only
collection, original command/outer timeouts, original error behavior, native
Value construction, SSH/helper integration and route gates still need completion.
Any retained Python collector must remain an explicit open dependency. Linux
collection uses fixed `ip`/`ss` operations and Thunderbolt metadata; Darwin uses
the original fixed `ifconfig`/`netstat`/`lsof` collection.

This directory changes no existing route registration, production profile,
source manifest, qualification status or Rust implementation. Repository-wide
release gates have not run for this isolated component. Integration into another
Runtime tree requires regenerating source manifests and derived ledgers from
that actual final tree.

## Optimized Python entry refusal

The successor to commit 1503b137fef6745c341e39d131e0eea072eeecd4 explicitly
checks __debug__ before imports in all five development entries and the new
verify_entry_guards.py verifier. Both -O/-OO and PYTHONOPTIMIZE=1/2 are observed:
24 refusals across six entries, before any requested output is created.

Run verify_entry_guards.py with -I -B and a fresh --output directory to reproduce
these checks. Normal execution was then requalified with a fresh original Rust
build, fresh B0/B1/B2/B3 and all 244 native calls. HIA and native image bytes are
unchanged. The composition changes only its author-file identity.

New source-bound refusal, original-reference and complete-replay summaries live
in receipts/entry-guards-v1/. EVIDENCE_INDEX.json binds the full per-case and
compiler-generation reports retained remotely by exact size and SHA-256. The
previous receipts remain unchanged and retain their original source identities.
This guard repair grants no additional route or production status.
