# HIA scalar evaluation and rollback on 2026-12-28

An MCP client exercised eleven HIA tools on a configured Linux x86-64 Worker.
The test removed 128 explicit additions of zero from a wrapping unsigned byte
function. Both shared objects returned the expected value on all 256 inputs.
Their file sizes were 17,816 and 13,720 bytes, a reduction of 4,096 bytes
(22.99%). The selected metric was `artifact_bytes`. This synthetic example
provides no speed comparison with Rust or C++.

## Scope and versions

The comparison checkout of Runtime was `28bcc3cf2a51cd0614c21a414a2e81b784299f82`.
Its source pair selected Hepta `e8e4620c38ddad64a57a8fc54aed027fb85b82b7`.
The source-pair checker read the tracked file bytes of a clean checkout and
observed the default Worker installation. All three pins below matched the
live manifest. The live Worker also reported a native helper bundle. Matching
these pins alone does not attest the build of the running controller.

| Installed identity | SHA-256 |
| --- | --- |
| Catalog | `e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9` |
| Worker | `66cafa9be89f637b5cff3ac4d66430d2282c16830399542db4920a44426d7498` |
| Backend | `b657c65daaf6932af8847853e0952514b5ea973421d827917ef54504b2f52e98` |
| Native helpers | `7989f17fd12929886b3dc33c00a51efbc42fe886bffd9d5850e1fed090f7f9cc` |

The live contract was `hepta.hia.agent-native.v1` with the default catalog.
The compiler was `hia-direct`, targeting `x86_64-unknown-linux-gnu`. Both the
frontend and the Worker were Python-hosted. The service advertised Core v1–v9,
machine plans v1–v5, and object and shared output. The client exposed eleven
of the twelve entries in the selected catalog. The remaining tool,
`hia_slot_status`, was unavailable in this session.

## Reproduction

Use the original Hepta revision's `tools/hia_agent_native_qualification.py`
with a fresh private test namespace. Its `Session` and `ToolClient` implement
the artifact, budget and context conventions used here. Use new keys for a
new independent experiment and retain the original keys for observations.

1. Call `hia_describe` and `hia_read` to obtain the manifest, target, validation
   and compiler profiles. Retain inputs with `hia_artifact`. Freeze the exhaustive
   workload using `hia_context` with zero warmups, one repetition and expected
   result `(x + 7) & 255` for every integer from 0 through 255 in order.
2. Import a `hepta.hia.program.v1` Core JSON module named `audit_runtime` using
   `hia_candidate`. Its sole pure function `transform(x:u8)` returns one u8.
   In block `entry`, assign `increment = const 7` and
   `sum = int.add.wrap(x, increment)`. For the baseline append `zero = const 0`
   and a chain of 128 `int.add.wrap` operations adding zero to the previous
   value, starting at `sum` and naming outputs `res0` through `res127`.
   Return `res127`. The candidate returns `sum` immediately.
3. Freeze a second context binding the baseline, the same workload and the
   artifact-size objective. Require Core admission, behavioral equivalence and
   encoding check. Import the candidate and request a baseline summary with
   `hia_inspect`. Use `hia_verify` for admission and exhaustive Core equivalence.
4. Emit both shared objects with `hia_emit` and canonical lowering. The receipts
   recorded linker use and no LLVM code generation or external assembler.
   Recheck the candidate encoding, then run `hia_evaluate` with the retained
   verification and build receipts. Read all 13 measurement pages, concatenate
   their UTF-8 contents, and compare the full 815,623-byte digest below.
5. On a fresh isolated slot, `hia_adopt` advanced generation/epoch from 0/0
   to 1/1. A separate conditional adoption at 0/0 returned
   `E_HIA_GENERATION_STALE`. The `hia_rollback` response reported 0/2 and
   the original baseline artifact digest.

A separate `hia_verify` check of the final candidate returned `proved` for
`hia.agent.safe-core.scalar-supplied-elf.x86_64.v1`. This check was independent
of the adoption decision. Its scope is one unsigned acyclic scalar function,
all-input return/abort behavior, modeled memory bounds, saved SysV state and
termination under the declared ABI, loader, model and solver assumptions.
Concurrency, hostile callers and hardware faults remain outside this claim.

For 21 selected requests in this first experiment, the client also read the
original Worker terminals and complete reports. All 21 had distinct job and
request identities, confirmed durable output, empty stderr, a successful Worker
exit, and a matching recomputed request digest. Twenty responses matched their
Worker data directly. The stale-generation rejection carried an extra
`error_code=INVALID_ARGUMENT` field at the client. Its domain error and all
remaining fields matched. This observation does not qualify exact wire replay.

## Separate Agent machine plan

The client then supplied `hepta.hia.agent.machine-plan.v5` against the same
candidate Core. It assigned `x` to `r8` and `increment` to `r9`, preserved the
`r10` and `r11` scratch assignments, selected `mov32_if_exact`,
`imm8_if_exact` and `branch`, used alignment 1, retained the original block
order and specified `transform` as the sole function. The plan proof checked
control flow, lifetimes and path effects conditional on the canonical lowering
and encoder. The client passed the exact plan receipt to `hia_emit`.

The resulting shared ELF differed from canonical emission. Re-encoding and
independent scalar refinement both returned `proved`. All 256 outputs matched
for each executable. The planned file was again 13,720 bytes. The 4,096-byte
saving over the original baseline came from the Core rewrite. The explicit
plan provided no further file-size reduction. This plan was never adopted.

## Retained digest summary

| Subject | SHA-256 |
| --- | --- |
| Baseline Core | `7610b86ff6a56e19d6193b3f2692710abeb993a7b966d28ef9c82efddfad3a0a` |
| Candidate Core | `049f25bd00595f8b6c3a6c3a00583835f8d428f6a879b3f00ca9d27cec7b4ba0` |
| Baseline shared ELF | `13f71a08b6241c87b44e4b69b3d511d386de644f5b7917fbebca5d83b6ef189f` |
| Candidate shared ELF | `30e86346cc263e58da246d5f46a1f036cb570a9d98a01bf1221ac34f02078727` |
| Admission and equivalence receipt | `08fdec640e05fa13593434b12e1bddf55e5bdd3119e150f59f21e1f7a45b5dbb` |
| Encoding receipt | `b5d3a8520052ae3ef8a463d549a592e99074fd1853e57a17f8f0d412dc5785aa` |
| Independent refinement receipt | `a0dcc60b1c008922e3ebd2fdf13c84be9ff2ec063716b8f50c0b743b83331320` |
| Evaluation receipt | `dcf144df797766c5392aad1288f487787b62b2c773f2e2fbeaf723667f048aed` |
| Complete measurements | `c40bca460fe6ece60fef9c081574eacd50e1aea04e7cce577d7ab0e34f6e8f68` |
| Adoption receipt | `d4c3221378e7d795c8e815e35fdf3be4e2be0ee79c694c169a010277c87a2432` |
| Rollback receipt | `a848fcfea062df5738e1d8ce3d2172547ef7850566ce60dc132ca1ea8ab03321` |
| Agent v5 plan | `a10f0ebd3ec6aec1356c665bbc73ee45028205a64b4971fd50a61d199c788e2e` |
| Plan proof receipt | `7cb45ba67e9c3f0d27d96e7170ff25913271bbff3405365eeeafc176d8047cdc` |
| Planned ELF | `d769c5bf4f6b592897c9c83d98eb42140327ddd63d0c95990dd4c53fc315ccb7` |
| Plan encoding receipt | `c25db04673eec5e680e2157bf00a641c6c26f678bba6029b43f46a7d9be74b43` |
| Plan independent refinement receipt | `026754e431abef97bc0425c41d49ccd1e305c135d8729ef441b55218f5582e46` |
| Plan evaluation receipt | `576c66f31bf1e6041705a79389dc1def7590ecc90d1d6e5fce2a780f4ff04830` |

These digests identify this observation. Fresh runs include different timings
and receipt identities. The source-pair and client checks do not establish an
independent final slot snapshot, private controller restart, installed-release
lease consumption, full self-hosting or qualification of another source pair.
The [cross-host qualification](HIA_CROSS_HOST_LIFECYCLE.md) requires separate
evidence for those lifecycle claims.
