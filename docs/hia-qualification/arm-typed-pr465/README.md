# Original ARM and Typed native integration qualification

[PR 465](https://github.com/TrillionniumFoundation/hepta-runtime/pull/465)
integrates the ARM object-worker paths while preserving the current Typed
workspace contracts. It was merged as `51156c6cf42f5e6955fa28d1442d4c8f44b1630f`
after all five original current-head workflows passed.

The complete original native integration report records **117 passing checks**,
unchanged source identities after execution, and no cleanup errors. The original
cold, language, Typed prerequisites, native/MCP/SSH and owner-consumer gates all
ran. Both the exact-head and prospective-merge Rust jobs passed their original
feature configurations and final release, cancellation and backpressure gates.

## Exact execution identity

| Input | Commit | Tree |
| --- | --- | --- |
| Actual Runtime checkout | `1ed8a8e5e2239b9c9a774e191dcc2e5ea8506b07` | `ba26552baf9d788d441f0213811ecfb5e9ac36c0` |
| Actual Hepta producer | `dafd797f12c3175241d5977166a243db51b2cea7` | `37ab1fd742e3c487c79fc9bca0ef92bc1bb7fcf4` |
| Resulting main merge | `51156c6cf42f5e6955fa28d1442d4c8f44b1630f` | `3d25bc0f60d0b1f91eb3f7bddf15d7c977bc3bc1` |

The qualified source checkout is the one recorded inside the actual report.
The workflow artifact's prospective-merge name does not change that identity.
The resulting main commit preserves the 12 reviewed ARM/Typed paths and the
231 later source-map files. The original run is not relabeled as execution of
that later main tree; main's subsequent workflows have their own identities.

## Durable original reports

This directory retains three complete original JSON reports, losslessly
compressed. `REPORTS.json` records each original artifact member, full raw
length and SHA-256, compression identity, part identities and workflow references.
`SUMMARY.json` exposes the original check results and scope without requiring
the full native report to be decompressed.

| Original report | Uncompressed bytes | Stored compressed bytes |
| --- | ---: | ---: |
| Native integration | 153,412,079 | 1,428,164 |
| Cold build and replay | 134,193 | 55,931 |
| Language assertions | 282 | 218 |

The native report uses three bounded XZ parts. The other two reports use gzip.
No report bytes have been edited, truncated, normalized or replaced by a digest.
The whole 149,602,245-byte workflow artifact is not duplicated here. It contained
5,917 archive members and was independently checked against SHA-256
`231a26c3715ecdc8153887731faf2b855b1982ba3101ab73a3459ef45ff2fc32`.

[Original native run 49328129292](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/49328129292),
job `151789495377`, and
[artifact 16784001687](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/49328129292/artifacts/16784001687)
remain the execution provenance. Rust run `49328129277` contains exact-head job
`151789738973` and prospective-merge job `151789739502`. Common native run
`49328129286`, native-helper run `49328129299` and hygiene run `49328129275`
also passed.

Verify the retained files and original report identities:

```sh
python3 -I -B verify_reports.py
```

Optionally reconstruct all three original JSON files in a new directory:

```sh
python3 -I -B verify_reports.py --extract /path/to/new-report-directory
```

Verification makes no new native calls. It checks the 117 original results,
source identities, unchanged post-run sources and preserved scope directly
against the complete native report.

## Scope and retained failures

The actual integration uses hosted Python worker JSON and journal handling.
Its original `whole_worker_native:false` and `production_deployed:false` flags
remain unchanged. These reports do not establish whole-stack HIA replacement
or authorize removal of the remaining legacy implementation.

Earlier failing and cancelled candidates retain their original outcomes in the
PR history. The final candidate retains all underlying compiler, native,
worker and proof-process limits. Its outer audited workflow deadline is
60 minutes; the complete JSON Core fixture has its separately reviewed
180-second total transport context. No failed original acceptance gate is
relabeled as passing by this archive.
