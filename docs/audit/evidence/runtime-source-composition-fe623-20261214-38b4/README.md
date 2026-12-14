# Exact fe623 source controls and original evidence

This directory records the one completed source-only gate for Runtime
`fe62398854adf9126bf6dab225fb97259210b2cf`, tree
`4cc686279b755beb0696fa015bbc3775361c7f09`.
Its parents are `8b6b970a2d380c839933a4be2265baa4d6c6b6e8` and
`debf8a0dbeefe485f750d96ec508bb766ba38312`. This evidence-only child retains
the tested product bytes. The execution result belongs to exact fe623 source.

## Actual result

Original configured-host job `rog:1a27476a43e-10ced-18dab` succeeded with exit 0,
no timeout, complete durable output and confirmed terminal publication.
Total elapsed time was 69.62476162193343 seconds.

| Original command | Actual result |
| --- | --- |
| `cargo fmt --all -- --check` | Exit 0 |
| `python -B tests/rea_compatibility_ledger_tests.py -v` | 29 passed, 0 skipped |
| `python -B scripts/rea_compatibility_ledger.py check-mapping` | Exit 0; 0 qualified, 229 OPEN |
| `python -I -B tests/test_hia_native_helper_mcp_integration.py -v` | 104 passed, 0 skipped |

The 104 effective integration cases include three inherited cases. These are
mock/unit controls. No real Worker, native HIA program, public SSH/MCP campaign,
permission/cgroup experiment or Rust compilation was executed. The earlier
9224 four-configuration Rust results retain their original source identity.

The original outer limit was 900 seconds, inner supervisor 840 seconds, normal
source commands 120 seconds each, Git fetch 180 seconds, and cleanup 3 seconds.
The gate used zero retries. These source/preparation limits did not change
business budgets.

## Source and inventory

All 9,004 tracked files, totaling 350,986,032 bytes, were checked against actual
Git blobs and modes before and after the commands. Both maps are 2,389,506 bytes
with SHA256 `489401466288146983f61b1fda28ed0392ec5d4b28b5dc84ba02d54796428f34`.
Both original Git status observations were clean.

All 373 REA mapped inputs match the ledger and original 8b6 Git objects.
That count includes non-Rust files. Cargo.toml, Cargo.lock, build.rs, src and
vendor also retain their original 8b6 Git objects.

The added HIA namespace's 2,721 declared source files and 18 unique direct
owner sources match their declared byte sizes and SHA256 hashes. The packed
`weight_bellman_plan` capability is recorded separately. Zero public routes
were executed; this inventory check does not establish the 39 routes, declared
136-tool boundary, a migration or a whole native product qualification.

The unchanged REA ledger SHA256 is
`4eb9a530626685e6ee82e03c0a559840f99b3ddbf4bc44e6eb6155ffccf8f0e1`.
Its 229 OPEN entries and `NOT_REVERIFIED` raw-reference state remain unchanged.
The source snapshot retains the actual recorded shallow Git boundary, and
does not claim complete repository history.

## Complete originals

[SUMMARY.json](SUMMARY.json) describes the finite result and original commands.
[originals/RESULT.json](originals/RESULT.json) is the unmodified report.
Original launch/terminal/output records are under `observations/`.
Exact driver/bootstrap, prior same-byte unit scope review, raw source commit
and merge proof are under `provenance/`.

[ARCHIVES.json](ARCHIVES.json) lists 24 base64 parts. Decode each listed part
and concatenate the decoded bytes in ordinal order to restore
`ORIGINALS.tar.xz`:

- Compressed bytes: 1,061,468.
- SHA256: `83520a91d9323f3dcb5cdcee33afce4656e77e6ddba89931d9bca352fe578ed5`.
- Regular members: 100.
- Expanded original bytes: 12,621,807.

[MEMBERS.json](MEMBERS.json) lists every original member name, mode, size,
SHA256 and Git blob hash. This includes full before/after maps and every command
stream, including empty streams. Tar uid/gid/mtime metadata is normalized;
member names, regular-file modes and bytes are preserved.

The separate archive-only job `1a27481514e-10ced-18edb` succeeded. It read every
archive member back and verified that original files retained their bytes and
modes. It did not replay the source gate.
[PUBLIC-READBACK.json](PUBLIC-READBACK.json) records reconstruction of the full
original XZ and all encoded/decoded part pins. Intermittent retrieval failures
are separate from the successful original executions.

This commit publishes evidence. It does not modify product source, transfer
parent qualifications, move a source ref or close actual Worker/whole-product
boundaries.
