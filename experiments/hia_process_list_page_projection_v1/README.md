# Private typed paginated inventory projection v1

This independent HIA component closes one pure operation in the original
`process_list_page` route before fingerprint/token creation. It imports
`compare`, `load` and `put` from the previously qualified native page renderer
with exact inverse AST verification. It preserves the **complete original order**:
after the caller's already-completed all-record/source validation, filter the
typed optional host, refuse a selected timestamp outside the original u64 JSON
range, then produce a stable ascending UTF-8 identity permutation. Equal keys
retain source order. Filtering and stable bottom-up merging execute in HIA;
the caller supplies the source descriptors, not a preselected or presorted list.

The selected immutable Runtime input is
`a18a0db39a02c1d2ab79e27168cd7b43bcb520d4`, paired with exact Hepta
`804e19ddb20f96d9b4bcc5eac35ea0e561ba8701` (Core tree
`616a1b9363df3b7d2a8a5d613d056f506a82f495`). The original Rust reference compiles
the *unchanged* three statements extracted from the actual
`jobs_inventory_cache::snapshot_from_rows` body. The disposable Rust fixture
adds a source-index field so the exact selected permutation can be observed;
it is not a complete snapshot constructor. Original source-file and statement
identities are bound in `COMPOSITION.json`. The digest, random token, snapshot,
host authority, pending worker, owner lease fence and final MCP publication
remain with the original owners.

## Typed ABI

The request is 48 bytes followed by 48-byte descriptors in input order and
borrowed UTF-8 byte spans. All words are unsigned little-endian. The caller
must retain admitted typed UTF-8 originals and their owner/source proof. The
component does not validate arbitrary UTF-8, authorization or record schemas.

| Header offset | Value |
| --- | --- |
| 0 | Magic `PJPSQ001` |
| 8 | Original record count, at most 508,400 (the original theoretical inventory record bound) |
| 16 | Host filter present (0/1) |
| 24, 32 | Filter offset and size; both zero if absent |
| 40 | Reserved zero |

| Descriptor offset | Value |
| --- | --- |
| 0, 8 | Original u128 timestamp low and high words |
| 16, 24 | Identity offset and size |
| 32, 40 | Host offset and size |

Each nonempty span must begin after all descriptors, and every span must fit
in the request. Valid count is not a claim that every such raw fixture passes
the original owner's complete retained-byte or source-record admission. Empty
spans may use zero offset.

The separate workspace uses two arrays of selected source indices, at most
16 bytes per selected row. The output is magic `PJPSR001`, status u64 and selected
count u64, followed by original source indices on success. Status 1 returns only
the 24-byte header for the original selected timestamp error. ABI preflight
returns `0xffffffff` for invalid framing, `0xfffffffe` for insufficient output,
or `0xfffffffc` for insufficient workspace, leaving output and workspace unchanged.
Input and outer guards remain unchanged. Direct uses the original explicit 1 MiB
foreign borrowed-buffer extent; the wider tested cases execute only on Selfhost.

## Actual local comparison, not production registration

Fresh B1 and B2 reproduced identical native compiler bytes
`b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96`.
The generated HIA source has 9 functions, 89 blocks and 425 operations. Pinned
Rust 1.95.0 compiled the actual extracted original statements independently.
Selfhost passed 138 original response comparisons (31 semantic range refusals);
Direct passed 136 within its existing extent. Both passed 133 independent ABI
controls and one exact fitting output/workspace case. Selfhost exercised 65,536
descending selected identities and the 508,400 theoretical bound with all
wide-timestamp rows filtered out. Unicode, stable duplicate keys, empty inputs,
selected versus unselected wide timestamps and deterministic randomized inputs
all preserve exact source selection and error bytes. The actual native call
totals were Selfhost 272, Direct 270. No performance ratio is inferred.

`PUBLIC_SUMMARY.json` contains exact source/result hashes and scope from the local
comparison; no machine executable is included. Reproduce on isolated clean
checkouts of the exact Runtime parent and Core (not the additive experiment
head), using an original Rust 1.95 binary and external fresh evidence paths:

```sh
python3 -I -B author.py --runtime /exact/Runtime-a18a0d \
  --hepta /exact/Hepta-804e19d --output /new/source-output
python3 -I -B qualify.py --runtime /exact/Runtime-a18a0d \
  --hepta /exact/Hepta-804e19d --rustc /exact/rustc-1.95 \
  --output /new/comparison-output
```

This is an additive experiment **outside** the selected production HIA compiler
source closure. No ordinary dispatcher or registry change, no production
40-of-138 claim, no source/host ownership, no fingerprint or random-token
generation, no lease renewal, no job action, no installed worker, and no old
stack removal follows from this evidence. The original validated snapshot
owner, native page cursor/render/wire composition and pending/fence operation
must still be integrated and qualified as a single real route.
