# Canonical neutral owner for the confidence-gauge extension

Status: isolated implementation; source freeze and qualification remain required. The workspace-input gauge baseline at commit 08c930228e141cbe92ed07a985ce25b303ced11d remains frozen. This proposal changes file ownership and source admission. It does not change the gauge arithmetic, choose another B head, increase patch limits, or claim net-value qualification.

## Required separation

The existing native weight Manifest v1 describes a fixed-length TensorPatch. Its source-size, edit-count and inverse checks cannot honestly represent a 4324-to-4373-word extension. A zero patch or the typed 4324-word capability is not an extension constructor.

A new canonical-neutral owner must authenticate an original lossless 4324-word overlay, deterministically construct the already specified canonical 4373-word container, publish it into a separate private namespace, and hand a non-serializable source capability to the gauge guard. The original model is never overwritten. The guard's inverse still returns the 4373-word neutral container; it does not truncate to 4324.

## Interfaces

Two separate MCP operations are proposed.

1. `weight_confidence_gauge_neutral_create` accepts only the exact creator profile, compiled creator identity, original base path/SHA256 and exact original checkpoint JSON/SHA256. It accepts no new weights, public schedule, destination path, formula, output bytes or edit budget. The base path must remain in the administrator-configured workspace roots and outside private artifact state.

2. `weight_confidence_gauge_owned_guard` accepts the existing gauge quality inputs, plus a `neutral_artifact_id` in place of a neutral workspace path and digest. Its explicit owner-bound guard profile is `hepta.joint-renewal.confidence-gauge.owned-normalized-policy-delta-guard.v1`. It derives the original inner mathematical profile `hepta.joint-renewal.confidence-gauge.normalized-policy-delta-guard.v1` internally. It authenticates the supplied original base again, admits a B-only candidate, and delegates to the same complete normalized policy Delta program.

Creator profile: `hepta.confidence-gauge.canonical-neutral-owner.v1`.

Both schemas deny unknown fields. The existing workspace-input Params/tool remain available and keep their workspace-only boundary. No user-selectable private root is introduced.

## Canonical file and provenance

The neutral bytes remain exactly the baseline canonical import: the frozen original 4324 words followed by a bitwise copy of B48 and B bias, in the existing specified header and little-endian payload format. Native and external builders given the same authenticated original inputs must produce the same complete neutral SHA256.

The new namespace is `state_dir/weight-neutral-artifacts-v1`. Each final artifact directory contains only `model.safetensors` and `manifest.json`.

The strict manifest has a new schema `hepta.weight.confidence-gauge-neutral.v1` and ID prefix `wgn1_`. Its identity is a domain-separated SHA256 of canonical manifest fields excluding its own ID. It binds the creator implementation identity, original base path and full-file digest, checkpoint-string digest, exact neutral digest and length, fixed layout version, arithmetic profile, original count 4324 and total count 4373. It contains no TensorPatch, replacement words or inverse pretending that extension was an in-place edit.

Readers recompute the manifest ID, enforce its fixed constants and bounds, reject unknown/duplicate fields, open only regular owned private files without symlinks or hardlinks, check the complete neutral digest, and compare full canonical bytes derived from the authenticated original checkpoint. Shape-only or digest-string-only admission is insufficient.

## Publication owner

Implement the owner as a child of `weight_artifact` so it can reuse the existing private-directory checks, exclusive directory lock, create-new private files and rename-without-replacement primitive. Its schema, manifest reader and quota remain separate from generic TensorPatch manifests.

Use a fixed bounded store: at most 128 entries and at most 512 MiB retained content; each neutral file is at most 3 MiB and each manifest at most 64 KiB. Pending directories count toward both bounds. This does not change the generic weight artifact store's limits.

The constructor acquires exactly one new-effect admission and retains it in a spawned owner until publication and final verification finish. It performs these steps:

1. Validate request/source identities and bounded unique JSON; derive the canonical neutral bytes entirely in Rust.
2. Confine and authenticate the original base descriptor, including embedded JSON and all 4324 payload words.
3. Create/verify the new private store and lock it exclusively.
4. If the deterministic final ID exists, verify its complete manifest and neutral bytes before returning a reused receipt. A conflicting or tampered artifact is an error and is never replaced.
5. Create a unique private pending directory and create-new 0600 files. Write and fsync the complete model and manifest, then fsync the stage directory.
6. Recheck the source descriptor identity and complete source commitment before publication.
7. Rename the pending directory to the final ID with no-replacement semantics, fsync the store, and read back/authenticate the final artifact.
8. Ordinary failure cleans only this operation's known unpublished stage. It never deletes an unrelated stage or final artifact.

A crash can leave an unpublished pending directory. It is retained as evidence and counted against the quota; this version must not claim general crash compensation or remove unknown partial stages. Identical retries can return a fully verified already published final ID. Reconciliation of a fully fsynced pre-rename pending stage is a separately stated capability if implemented and tested, never an implied claim.

## Private source capability

The neutral reader returns an opaque Rust value with private fields containing the exact verified neutral path, owning directory, neutral digest and bound original input identities. Only the native neutral owner can construct it; it is not deserializable.

The owned guard must compare the capability's original-base and checkpoint digests to its own request, then reauthenticate the canonical container. It may pass the capability's exact single owned directory as an internal source root to Standard apply. This mirrors the existing inverse's use of an owner-verified artifact root. Ordinary public patch inputs and the existing workspace gauge guard never receive that private-root authority.

Do not remove the workspace guard's state-prefix check or add the whole state directory to controller workspace roots. Do not accept a caller path inside private state merely because its digest is correct. Do not expose a generic constructor of the opaque capability.

The Standard patch still derives only changed indices [4324,4373), at most 49, through the unchanged 1024-edit route. The typed 4324-word capability remains unrelated. Recovery still authenticates the entire neutral bytes and independently rechecks the original base.

## Identity and output semantics

The creator and owned guard have domain-separated compiled identities binding their controllers, owner implementation, canonical serializer and shared policy/owner dependencies. The frozen mathematical source files receive separate digests so file-ownership qualification is not presented as another mathematical result.

Creator receipts report source and neutral hashes, owner ID, complete byte length, fixed word counts, whether a final artifact was reused, native construction, source-not-modified and production-ineligible status. They claim no model inference or behavioral improvement.

Owned-guard receipts identify the exact neutral owner ID, outer owner-bound profile and inner mathematical profile, retain all existing gross-value/cost limitations, and record the standard candidate plus canonical inverse. Native construction does not establish independent inference-cost calibration or all-state net noninferiority.

## Required qualification

Freeze implementation source before running tests. File-safety controls are separate from mathematics.

- Positive construction: exact byte equality to the frozen canonical serializer, original-base bytes preserved, copied tail49 exact.
- Idempotence: identical retry verifies and reuses the same final artifact; a changed source/canonical manifest cannot replace it.
- Before-publication refusal: wrong source/checkpoint/implementation hashes, malformed JSON, altered dimensions, symlinked roots/members and hardlinked input/output where forbidden.
- After-write controls: corrupt model, manifest, identity, length, owner or permissions fail readback; no unsafe fallback accepts them.
- Boundary controls: unrelated private paths cannot mint a source capability; caller-supplied private roots, arbitrary output bytes and typed4324 routes are absent.
- Owned guard: positive and negative full-policy synthetic controls retain the original 4324 prefix and recover exactly to the native neutral container on both decisions and ordinary evaluation errors.
- Cancellation: retained constructor/guard ownership outlives a dropped caller at the relevant publication boundary.
- Quota and no-replacement: bounded entry count/bytes and pre-existing conflicting final paths fail closed.
- Registration, effect-owner inventory and current REA source projection are updated without changing historical REA qualification claims.
- Add the gauge research executable to the existing CI package allowlist in this same next source revision. Existing package tests must verify all archived bytes and manifest identities.

Actual 128-world mathematical comparisons remain the separately frozen baseline's priority. They retain old NumPy expected words and separately report word, action and native value verdicts. A native-created container can later be checked byte-for-byte against that baseline's neutral file without silently creating a new expected model. No fresh-512 development or production activation is authorized by this design.

## Active-model integration boundary

The creator and owned guard report active_model_pointer_changed=false and production_activation_supported=false. Their exact inverse is an immutable research artifact. It is not a switch of a serving production model; active-pointer ownership, deployment and live rollback remain a separate integration blocker. The research executable now accepts neutral_create and owned_guard requests with separate compiled-identity queries. Its release binary is included in the retained CI research package allowlist; this does not publish a GitHub Release or deploy a service.
