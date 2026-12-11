# PR442 REA source projection refresh

This checkpoint repairs the stale current REA source projection introduced by
the HIA original-observation diagnostic change. It preserves the original CI
failure and the complete preceding ledger. It establishes repository source
mapping consistency only: **229 upstream operations remain OPEN and zero are
qualified**. Raw upstream reference authenticity was **NOT_REVERIFIED**.

## Source and failure identity

The public PR442 head is `3bd7551cb1b598d0479a04ca9ff4f75951808ad4`.
This repair starts from the equivalent local commit
`2c5b753f5a315c03cfda2dc8c7f18a1f55a6161c`, whose tree is
`9e9e8786b0fb56d0619dee25425b61ac1b311e29`.

[Repository Hygiene run 48700061395, job 149697101867](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48700061395/job/149697101867)
failed at step 9, **Retained REA evidence consumers**, when
`python3 -B scripts/rea_compatibility_ledger.py check-mapping` reported:

```text
stored ledger differs from current repository mapping/source projection
```

The complete original job log is preserved in
`repository-hygiene-original.log.gz`; its decompressed SHA-256 is
`559c63470bd4f5548696d471ecaa01bcda11272d1ebd1ba360e451ce112f21cb`.
The local check before this refresh independently returned exit 2 with the
same error. Neither result has been reclassified as a pass.

## Exact cause and change

The existing capability map already includes `src/mcp/runtime/jobs.rs` in its
runtime source closure. PR442 changed that file, but the generated current
ledger still described its preceding bytes:

| Field | Before | After |
| --- | --- | --- |
| `jobs.rs` byte count | 181657 | 183579 |
| `jobs.rs` SHA-256 | `7227e3f3fa36ee4069e2ddd5d1afe7185f0a8baa14bcd8881d955c0f577975d4` | `8a730eb5b38142981e6f88ba97f28d0c8ae4c539a6824ffb37d53679441fce72` |
| Mapped source manifest | `1e55fbe7f35048f858b3728dbbcdd8be379bab9d92cb2be19e781b1d0e6875a2` | `7f6f8b0bfb81745adfede242922e4caaa0e94fac80189c6cf6ac72dc13f8032d` |
| Ledger SHA-256 | `2d32b007467a5914ffc95ae0b7480a8810090f4df5102f97e1d218a404f98411` | `c865e790b9d8b624e61b86cdbf23365ade5ff3fc2c3f908941b920a932b68f40` |

The preceding `jobs.rs` bytes match both original main
`4cecfc3a5d3e1ab227b663751a3057ee30cdd10a` and integration parent
`5d9285e0b18345912f4da77254ad9ff1aa860d26`. This is a dependency of the new
source change, not an inherited mismatch in those baselines.

The current ledger was regenerated with the existing `published_pin`,
`snapshot_rows`, `assemble_ledger`, `write_json`, and `check_mapping` functions.
The immutable catalog projection digest was verified before regeneration.
Process launch was disabled during projection. Explicit assertions required
the only changed top-level field to be `runtime`, the only changed runtime
fields to be `source_files` and `source_manifest_sha256`, and the only changed
mapped file to be `src/mcp/runtime/jobs.rs`.

The other **372 of 373** mapped files, all **229** complete tool rows, all
**37** native interfaces, every qualification field, and the entire summary
are unchanged. INPUTS, CAPABILITY_MAP, ENVIRONMENT, the published upstream pin,
the generator, its tests, and the historical validation receipts retain their
original bytes. The Rust implementation is unchanged by this repair.

`REA_6_8_0_LEDGER.before.json.gz` preserves all 792075 bytes of the preceding
ledger. `source-projection-refresh.json` records both ledger identities, the
exact changed source record, and the preserved input/validation hashes.

## Ordinary source-only checks

| Command | Observed result | Meaning |
| --- | --- | --- |
| `python3 -B scripts/rea_compatibility_ledger.py check-mapping` before refresh | Exit 2 | Original stale projection remains recorded as failure. |
| `python3 -B scripts/rea_compatibility_ledger.py check-mapping` after refresh | Exit 0 | Current mapping and source projection agree. |
| `python3 -B scripts/rea_compatibility_ledger.py check-mapping --require-parity` | Exit 3, as required | Strict parity remains OPEN for all 229 operations. |
| `python3 -B tests/rea_compatibility_ledger_tests.py -v` | Exit 0; 29 tests passed | Existing ledger integrity and projection checks passed unchanged. |

The original stdout and stderr streams and command results are preserved in
this directory. Both successful mapping observations explicitly report
`raw_reference_authenticity: NOT_REVERIFIED`.

No native workload, upstream oracle, historical qualification, Rust matrix,
release build, installed service, or deployment was rerun. The source-only
checks do not establish full CI success for the repaired candidate. PR442 must
remain unmerged until the required hosted CI gates succeed on its updated
published head and applicable prospective merge.

## Evidence integrity

`manifest.json` binds every evidence file except itself and `SHA256SUMS`.
`SHA256SUMS` additionally binds `manifest.json`. The gzip archives use a fixed
timestamp and can be decompressed to recover the exact original bytes; their
decompressed identities are recorded separately.
