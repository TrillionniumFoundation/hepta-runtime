# Exact effective LoRA radius in the existing atomic cohort owner

Status: implementation draft; the new core and its controls have not yet been compiled or executed. No new private candidate is authorized by this document. The previously completed single-tensor, two-word LoRA roundtrip remains a separate frozen result.

## Existing owner and the added gate

Base runtime source is `1ab43bf67cc1e8008422a1b243cb91b3712603f7`. Its `weight_artifact_cohort.rs` already supports one atomic union of several tensor patches. It pins one source file descriptor, validates every expected word, enforces the original maximum of 32 unique tensors and 1,024 total edited elements, enforces each member radius and one global factor-coordinate radius, computes the complete target hash, and publishes one immutable cohort directory. Generic inverse publication restores the complete original checkpoint identity. This work adds no second group owner and does not enlarge any of those limits.

The new research child prepares that existing cohort without creating a store, journal, artifact, or evaluation. Before publication, it reads both complete LoRA factors from the same admitted source, including an unchanged counterpart, applies the entire planned union in memory, and checks a separate exact effective-matrix radius. If this gate fails, the complete original file is read back and no candidate or inverse is published. If it passes, the original publisher is called once and the original inverse publisher is called once, with complete candidate, inverse, and original source byte comparisons.

An inverse artifact is not an active serving-pointer rollback. Publication, verification, or restoration errors retain the known candidate identity and uncertainty instead of claiming success. The admitted owner task retains the existing effect fence and concurrency permit through the complete operation. An RPC response deadline does not become a claim that its task stopped; reconciliation remains restricted to the same request identity.

## First closed semantic profile

The first adapter profile is the retained Laya action head only. It admits changes to `model.act_head.2.A` of shape `[1,64]` and `model.act_head.2.B` of shape `[2,1]`, either alone or jointly. All four scorer tensors and all header/container bytes outside this union remain protected by the complete file hash and byte transform. The complete six-tensor F32 layout is validated. The additional research-source cap is one MiB; it does not relax the generic owner's two-GiB cap.

The retained model source identities are:

- Immutable release directory digest `5662989b3ad20f9f05f3d9aa5995286d64c4b416a55ebb3638fcf772e52b3743`. This is not a Git commit.
- `model.py`: 10,971 bytes, SHA-256 `eb1603de93f3ed833b7cd2f47ea8bb085efb65180ea04a918b470a598ea5910b`.
- `resident_model.py`: 4,248 bytes, SHA-256 `5d4c0dc65fd5b765f4f01e949220854a352ef5cb2e984e5551d2470ec4f34cdb`.

The action adapter has no alpha/rank scaling. It acts on the first 64 columns of the full `[2,256]` base matrix; the other 192 adapter columns are exactly zero by the source operation. This embedding is an explicit profile commitment, not an inference from a measured norm. The effective Frobenius displacement of the active `[2,64]` block therefore equals that of the full embedded adapter. This action head represents ACT/ESCALATE; it is not the research model's Call/Put channel.

The profile validates the source declarations and binds them, the effective radius, the exact implementation identity, and the original proposal to the existing `dependency_manifest_sha256`. A matching declaration is not a deployed-host source capability. A future actual research driver must retain the independently read source and checkpoint receipts; the research API reports that it has not authenticated a live production model or its active pointer.

The arithmetic helper supports rank at most two for bounded synthetic algebra controls. That does not expose a generic scorer profile. Adding a scorer profile requires its own fixed row mapping and semantic source binding.

## Full joint effective displacement

For before factors A, B and jointly modified factors A'=A+delta-A, B'=B+delta-B, the gate computes the complete matrix difference

`D = B'A' - BA = B delta-A + delta-B A + delta-B delta-A`.

The cross term is mandatory. Independent A-only and B-only norms cannot replace this check. Conversely, a signed factor permutation may have a nonzero factor-coordinate displacement while D is exactly zero. The existing global factor budget still applies, so an effective gauge cannot evade the original owner's parameter budget.

Every finite F32 word is converted exactly to a signed integer in units of `2^-149`; no float multiplication or dot reduction is used in this gate. Matrix products are integers in units of `2^-298`, and the squared Frobenius norm is an integer divided by `2^596`. The implementation compares that exact integer rational against the exact square of the declared finite nonnegative F64 radius, decomposed from its bits. It does not round the squared radius through F64.

For finite F32 inputs, each coefficient integer has at most 277 bits. At rank at most two, a before/after effective component has at most 556 bits. At no more than 4,096 effective elements, the squared sum has at most 1,124 bits. The radius comparison remains below a 4,096-bit bound even for subnormal and maximum finite F64 radii. Dimension and time bounds are fixed in the helper. The existing pinned `num-bigint = 0.5.1` dependency suffices; no new package is introduced.

This is an exact real product of stored factor values. It is not a claim that a staged F32, BF16, or GPU forward equals a merged effective matrix word for word. It does not use exact rank as an approximation-error budget, and it does not infer post-calibration improvement from parameter norm or raw cross-entropy.

## Native integration contract

The child accepts the original cohort proposal, one closed source profile, the additional effective radius, and the expected implementation digest. Duplicate JSON keys and unknown fields are rejected. Only inference-only proposals are admitted by this research entry.

The sequence is:

1. Validate the closed profile and allowed tensor names; bind the full request and semantic contract into the original dependency identity.
2. Call the existing `prepare_with_roots`, preserving the original source descriptor and factor budgets.
3. Authenticate all six descriptors, capture the complete bounded source bytes, apply the entire prepared byte union in memory, and verify both complete source and target hashes.
4. Read before and after A and B from those two complete containers, compute the exact effective bound, and refuse before store/journal creation when over budget.
5. Acquire the existing store lock, original journal, and original intent; call the original `publish_prepared` once. No partially edited candidate is published.
6. Reopen the candidate through the original owner and compare its complete bytes. Attempt one original inverse publication even if the candidate verification reports an error. Missing or unauthenticated publication/restoration remains explicitly unresolved.
7. Reopen the inverse and compare every byte with the original capture. Independently re-read the still-open original source descriptor and verify unchanged original bytes and metadata.

The original `wc1_` cohort schema and quota remain the durable owner. The new entry is a research library/example and is not registered as a new MCP tool. It does not grant new model roots or production authority. No current frozen 4324, 4373, terminal-permutation, finite-session, or prior LoRA binary is modified.

## Required controls before any private proposal

- Both directions of the missing-cross-term error: a linearized budget can incorrectly admit an unsafe joint change or incorrectly reject a safe one.
- A-only and B-only degeneracies agree with the exact product result.
- A signed factor permutation has exact effective delta zero while factor bytes change; a zero factor-coordinate radius still refuses it.
- Subnormal products remain nonzero, and exact F64 radius comparison handles tiny and very large radii without float-square underflow or overflow.
- Invalid shapes, nonfinite factors, and negative/nonfinite radii fail closed.
- A synthetic joint change that improves a fixed scalar squared-loss fixture while each partial worsens it passes only as one whole proposal. This is a control, not actual model quality evidence.
- Over-budget and wrong-source cases produce no candidate artifact and preserve the complete original checkpoint.
- The existing native cohort publishes a joint candidate and one inverse, with complete byte equality and all protected tensors preserved.

The actual private two-tensor micro-edit is a later, single frozen proposal after review of this implementation and its controls. Its complete effective radius, original factor radius, and exact replacement words must be declared in advance. No sequence of patches is used to bypass either budget.

## Outcome boundaries

The result distinguishes a mechanical parameter-radius PASS, full-container restoration PASS, scientific model-quality evidence, calibrated decision utility, and NDU pricing. This profile supplies the first two only. No forward, training, calibration, solver, market operation, or production pointer change is performed. NDU remains Unpriced until an authenticated host measure, normalization/scalarization context, and actual price contract are available.
