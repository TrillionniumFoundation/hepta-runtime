# Native artifact owner for the Q32 cost-only objective

## Why the separate profile exists

A candidate may improve the linear endpoint-minus-fee objective and still reduce clipped NDU utility after a nonzero accumulated cost. The fixed-reference owner now has a separately named Q32 objective, and stored-normalized evaluation has its own explicit profile. The old raw, normalized-linear and reference-linear profiles retain their original value interpretation. A linear PASS is never imported as a Q32 PASS.

The two new owner profiles are:

- `hepta.joint-renewal.cost-only-q32-normalized-policy-delta-guard.v1`
- `hepta.joint-renewal.fit53-fixed-reference-cost-only-q32-policy-delta-guard.v1`

The older `finite-weight-session.v1` admits only its original raw and normalized linear profiles. Its cached replay verifies the source and inverse without fresh value/candidate revalidation; it cannot silently inherit the stronger Q32 owner contract. Both Q32 profiles are refused before that old session creates private state. A future NDU session needs its own versioned replay contract and qualification.

Both return quality under `hepta.joint-renewal.cost-only-q32-policy-delta.v1`. The first forbids a reference packet; the second requires the exact compiled reference packet. The generic objective name alone is not an admissible owner profile because it does not select an environment law.

## Mathematical and ownership contract

The native core constructs the full causal graph from the complete source checkpoint and supplied public schedules. Both networks execute their actual forward passes. Their selected actions are frozen for each physical state. Each represented fee must lie in [0,1] and is independently rounded to unsigned Q32, with ties to even. Every physical state starts with accumulated cost zero, and all legal continuation edges close the complete reachable cost domain. The objective is expected `max(-1, terminal reward - accumulated Q32 cost / 2^32)` at unit discount. All augmented contexts must have a nonnegative certified candidate-minus-baseline difference; the uniform mean gain at the zero-cost roots must also exceed the declared edit cost and minimum gain strictly. An uncertain sign refuses acceptance.

The bound is 65,536 contexts per world and 262,144 per request, in addition to the unchanged physical-state, cohort, request-byte and cooperative deadline limits. The owner invokes the core only with `NduOutput::Summary`; requests cannot select Audit or supply rows. Complete audit rows remain a source-identical research reader capability, not an extra owner input channel.

Before publishing anything, the owner authenticates the entire original F64 container and original checkpoint, validates all 4,324 parameter words and the exact displacement radius, and binds the intended candidate identity. The durable intent includes the complete canonical request digest, owner profile, Q32 objective and environment law. Its transaction semantics are distinct from the reference-linear owner. Stored and fixed-reference Q32 requests still have different request and intent identities, so a completion from the other environment cannot authorize reuse.

The same retained Rust task owns candidate verification, value comparison, the complete inverse attempt, source revalidation and immutable completion. Mathematical acceptance alone cannot authorize success: candidate bytes, inverse bytes, original source, durable records and all recorded phases must also validate. The original source is never overwritten and no live model pointer changes. Failures before journal admission cannot promise persistent rejection; incomplete publications attempt compensation and explicitly refuse any unverified inverse. There is no universal recovery claim when the original source cannot be authenticated.

## Qualification scope

`PLAN.md` predefines reuse of the sealed ten-case native matrix. Seven changed candidates undergo actual registered MCP plan, artifact roundtrip and exact-request revalidation; three byte-identical candidates are refused before publication and are not counted as recomputed owner value proofs. Frozen Audit quality becomes expected Summary only by deleting each world's `rows`; every other value is compared exactly.

The decisive control uses the same frozen B49-to-v1 parameter bytes under both objectives: linear reference value passes, but Q32 reference value has 24 strictly negative cost contexts and must be refused with a verified inverse. Additional controls cover wrong environment, caller Audit selection, cross-objective and cross-law completion transplantation, no-effect parameter edits with no strict gain, fresh-process replay, and a real existing-artifact-quota inverse failure followed by identical-request recovery that remains rejected.

Final exact-source build, test, binary and MCP records are required before this integration is called qualified. Historical standalone and reference-linear results are retained independently. These disclosed schedules establish a bounded mechanism regression, not population or market validity, a new holdout, general discounted NDU, cost-adaptive policy optimization or production eligibility. No new model fits, optimizer calls or world draws are part of this qualification.
