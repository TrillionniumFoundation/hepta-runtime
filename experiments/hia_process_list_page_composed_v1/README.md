# Private actual paginated inventory composition

This is a fixed typed snapshot experiment on Runtime
`a18a0db39a02c1d2ab79e27168cd7b43bcb520d4` / Core
`804e19ddb20f96d9b4bcc5eac35ea0e561ba8701`, with the exact published typed
projection from Runtime experiment `d56efcdb9556e6efc8b969eb87a833fb7b93ab25`.
It is outside the selected production source closure.

The previously qualified projection HIA source is compiled again, from the
fresh identical B1/B2 compiler captured by that exact prior experiment. The
actual existing cursor, renderer and wire HIA sources are compiled with the
same B2. The actual projection output source-index permutation, not a Python
sorted list, supplies renderer rows. The current original Rust projection
oracle independently supplies the reference ordering. Actual native continuation
cursor bytes feed the native cursor decoder and the independent original
Rust cursor decoder on every subsequent fixed-snapshot page. Complete
native inner text and enclosing wire output are compared to the original
`render_with_lease` and actual pinned rmcp SDK serializer.

## Exact current original input

The complete current `jobs_inventory_cache.rs` Git blob remains
`6fa95c6e46d831f64068b1fe6f3781a7d7f30d8f`, byte-identical to the earlier
original renderer qualification. Current source inputs are captured from
the actual selected Runtime; the original renderer definition and existing
reference template are unchanged. The reference manifest direct dependency
configurations (serde, serde_json, rmcp 3.9.0) and all 102 reference-lock
dependency identities match current Runtime. The independent actual build
uses Rust 1.95.0 and an isolated Cargo home and target with 84 present local
crate archive checksums verified against the original lock; 18 unused
platform-specific archives were absent. The build succeeds offline, retains
exact original extracted source/lock and binary receipt, and removes only
its disposable isolated target/cache. Neither the shared Cargo source/binary
cache nor original owners are modified. `SDK_REFERENCE_RECEIPT.json` binds
those identities. Machine executables are not published.

## Actual current results

- 67,471 original finite typed cursor comparisons on current exact original
  Rust source, including all u16 limits and existing UTF-8/refusal corpus.
  67,546 total native cursor comparisons with continuations; 66,906 original
  semantic refusals. Exact response tag/token/after/step/limit/error parity.
- 13 native projection byte comparisons to the original Rust projection.
- Eight complete strict/captured fixed-snapshot traversals, each under default,
  1, 3 or 128 requested limit. Each starts with shuffled mixed-host typed
  row inputs and contains wide unselected timestamps. No selected row is
  skipped or repeated. 68 actual successful continuation pages and 128 selected
  identity occurrences, each exactly once in its corresponding traversal.
- 72 actual original renderer comparisons and 70 complete outer SDK wire
  byte matches. Two empty-page cases pass; the selected-wide timestamp
  refuses before render/wire; invalid limit/cursor refusals precede projection
  in the explicit typed traversal. Missing selected identity and oversize
  selected row return original renderer errors without invoking wire.
- All four actual current native machine images are freshly compiled and
  pinned. Source/support custody observed before and after is unchanged.

The input fixtures contain **explicit existing-value stand-ins** for token,
fingerprint, observation intervals, membership mode and lease values. They
are not actual source proof, issued snapshot tokens, validated configuration,
or consumed lease authority. No claim of stateful cursor freshness, physical
registry capture, complete source byte validation, pending background worker,
owner fence or lease renewal follows from these tests. No ordinary MCP
dispatcher, installed service or production route registration is changed.
Source registration remains unchanged at 39/138 on the selected #584 parent.

## Reproduction

Use isolated exact clean Core and Runtime parent checkouts; retain the
published #586 experiment commit in the Runtime Git object database and
recreate the prior actual projection evidence using its own qualification
driver. Supply a local Rust 1.95 toolchain bin directory and local verified
Cargo registry cache (no network fetching). Then:

```sh
python3 -I -B build_current_reference.py --runtime /exact/Runtime-a18a0d \
  --toolchain /exact/Rust-1.95/bin --registry /local/verified/cargo/registry \
  --output /new/sdk-reference
python3 -I -B compose.py --runtime /exact/Runtime-a18a0d \
  --hepta /exact/Hepta-804e19d --projection-sources /exact/published-projection-files \
  --projection-evidence /prior/exact/projection-proof \
  --renderer-reference /new/sdk-reference --rustc /exact/Rust-1.95/bin/rustc \
  --output /new/page-composition-proof
```

`PUBLIC_SUMMARY.json` binds the complete private report and canonical cursor
comparison records by SHA-256, retains flow/page/result hashes and aggregate
counts without publishing the full 33 MB raw response ledger. No timings or
performance ratio are asserted.
