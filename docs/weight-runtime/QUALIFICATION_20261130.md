# Qualified native weight-program owner — 2026-11-30

This research branch connects typed Rust weight edits to a real Runtime worker
and an authenticated HTTP MCP owner. It is based on commit
`d3d75c30719db966b004756f610007a7c723729e`.

## Implemented boundary

The shipped worker executes the native admission, typed ADD/SCALE/RANK1/PRUNE,
same-candidate verification, and complete-byte rollback. The MCP owner captures
an immutable input bundle, retains its existing effect admission through the
worker and publication, and stores create-only result artifacts and bounded
read pages. An uncertain original request is reconciled; it is never executed
again under the same owner, policy, request identity and retained intent.

The F32 family is a small rank-two safetensors family with supplied linear-row
verification. It is not a complete adapter inference or held-out quality test.
The F64 HeptaNeuron family edits 196 readout coordinates using bound, externally
supplied H49 rows and an exact dyadic DAG policy gate. It does not edit the hidden
network or prove feature provenance. The distinct 244-word full-network family
is subsequent work and is not included in this qualified revision.

## Executed qualification

The qualified Linux x86_64 build used Rust 1.95.0 and cargo-nextest 0.9.137.

| Gate | Result |
| --- | --- |
| Format | PASS |
| Locked all-target check and clippy, all features | PASS |
| Locked all-target check and clippy, no default features | PASS |
| Targeted native worker and owner tests | 17 passed |
| All-feature nextest | 2,651 passed; 44 skipped |
| No-default nextest | 2,610 passed; 32 skipped |
| Locked all-feature release, binaries and examples | PASS |

The final gate used 4,048.223758 CPU seconds and 1,646.543661 wall seconds.
The complete compiled-source snapshot commitment is
`4f6c58d8901d7b91c7fd579254b3334d0ffe7e282bfe02b4966c0bcba7f510b4`.
The 25,008,360-byte qualified executable has SHA-256
`5f873b3495e867c78d2b6f276506d891fb8c3603fab2d87ff431cc7a5f459ddd`.
The gate result commitment is
`9c68b25a77d1ce20a7dd07c84585a52a6ab307ad2c5164061e388fbf5d07ef3a`.

Actual engineering qualification made seven model calls: five through the
real guarded worker and two through real authenticated HTTP MCP. This comprises
six F32 linear-row forwards, 3,706 F64 head rows, and eight exact policy
evaluations. There were no hidden forwards, gradients, optimizer steps or fresh
worlds in this qualification. The HTTP run verified three immutable terminal
receipts, complete artifact hashes and pages, exact parent-byte restoration,
clean restart reconciliation, refusal of a different authenticated owner, and
refusal of the unauthenticated and ephemeral-stdio paths. Its result commitment
is `3f0d58502f870bdc53b1f2af7a2032e0f37ed981189cf622110ea16f5ec2d9d8`.

The four actual qualification owners, including two failed driver wrappers,
used 1.157075 CPU seconds and a summed 2.011607061 wall seconds. Preparation,
earlier build iterations, and packaging are separate costs. One first-case
driver compared wrapper metadata incorrectly; the completed native result was
audited without replaying that input. A separate HTTP client split a long SSE
data line before its first model call; that failure and its bounded parser
correction were retained. No earlier failure was rewritten as a success.

## Scope of the evidence

Private raw checkpoints, request bundles, output artifacts, operator state and
credentials are excluded from this branch. The retained private evidence
archive commitment is
`b8de23efa0a5de0deeabe86c576a585fe99ff50464d89050c235a1261b6f9b13`.
All generated qualification-token byte sequences were checked absent from the
sealed archive; credential directories were excluded.

These are engineering and supplied-evidence checks. They do not establish
independent model-quality improvement, all-state safety, feature provenance,
resistance to hardware power loss, or production eligibility. The actual
qualification did not configure an administrative transfer fence, although the
existing source and tests check the effect-admission path. No live model,
registry, trading service or deployment was changed.

The public documentation adds this report and labels the historical worker-only
note. Compiled implementation files retain the exact qualified bytes.

## Repository source-ledger reconciliation

The initial public commit `2b71c055cf3c45b8f5897c93c91ee22563ec1090` failed the separate Repository Hygiene mapping gate: the retained REA ledger still bound the previous contents of seven repository files. The original failure is retained in run `46422860755`. The ledger was regenerated in a separate checkout with the unchanged repository consumer, then checked with `check-mapping` and all 362 `rea_*tests.py` tests. Both checks passed; no native model was invoked.

This follow-up changes only the seven mapped source byte/hash records and their aggregate source-manifest commitment. All immutable catalog snapshots, tool rows, environment observations, behavior requirements and qualification states remain unchanged: the retained REA comparison still has 229 open tools and zero qualified tools. The raw historical package/catalog was not re-authenticated by this source-projection refresh. The consumer and its checks were not relaxed.

The regenerated ledger SHA256 is `60834367bc795fa277c52f5229eefe381f95d7988357536677f896869fc16329`; the source-manifest commitment is `bedfc6b71ba0c972f420f7ee2d79387bb3f632a5ceb9c06c5916787497588354`. The complete refresh receipt is `a4eb11f261d7a741c6caf4d9c3ba91b43586291425071db72080ebc380f285fc`. Runtime Rust sources, the qualified ELF and the earlier real-worker/HTTP evidence remain unchanged. This metadata correction is not an additional claim of REA behavioral parity.
