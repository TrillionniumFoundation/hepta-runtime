# Actual archived owner readback and complete member projection

This Rust adapter verifies the original Belief49 native owner evidence recovered from its SHA-pinned private archive. It returns a complete typed projection of the saved patch and restore records. It does **not** call the live runtime's `read_cohort()`, run an MCP service, edit weights, evaluate a model, invoke HIA, or switch an incumbent. It is a standalone verifier of the real archived native owner outputs.

## Evidence and source contract

The original outer archive is `Hepta_Belief49_Actual_HIA_Owner_20261220.private.zip`, 2,940,693 bytes, SHA-256 `de6adff82033d8f994ef47289491e2a345e4d19f317362b1beef7626bc64bde4`. The nested actual owner archive is 536,873 bytes, SHA-256 `2067c7994af801fb845b1f8556b6c42a9649f2cd2c78c92ca2ef5b582bf95fd2`. Private weights, edit words, response bodies, filesystem paths inside the original requests, and full projected JSON are excluded from publication.

`INPUT_PINS.json` commits to exactly 12 private archive members by relative archive name, complete SHA-256, and size. The extractor reads only those members after verifying both archive identities. It never executes archived code.

The schema contract is fixed by `SOURCE_PIN.json`: [cohort source](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b87cddaffb3afe1d7c9d854a77f9d74af7e6a0d8/src/mcp/weight_artifact_cohort.rs) and [tensor source](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b87cddaffb3afe1d7c9d854a77f9d74af7e6a0d8/src/mcp/weight_tensor.rs). The original owner has already implemented transaction confinement, locking, journal recovery, budgets and reverse patches. This adapter does not replace or repeat those operations.

## What the verifier checks

It checks every input's fixed full SHA and size; typed manifest fields; duplicate JSON keys; complete request-versus-patch member equality; every edited tensor's original safetensors dtype, shape, data offsets and byte extent; every requested index, exact old/new word and derived file offset; complete reconstruction of the already-saved candidate; complete restored source equality; exact inverse edits and parent relation; native artifact IDs recomputed by the pinned cohort serialization rule; matching pinned intent/outcome links and returned owner responses; and preservation of all five original owner identities.

The complete projected member descriptions retain both the request edit set and the verified patch changes. `VerifiedProjection::for_scope()` rejects caller subsets, additions, duplicates and any disagreement in the five identity fields. A matching historical identity proves only this metadata handoff. No current model loader or complete BehaviorContext is constructed.

The original owner's dependency manifest differs from the new Laya dependency binding. That mismatch is deliberately retained and rejected in the typed handoff test. The historical identity must not be rewritten to force scope admission.

## Reproduce without network or a model run

Recover the exact private archive through the official Library transfer helper, preserving its identity and checking the outer SHA above. Then, from this project directory:

```bash
python3 extract_original_evidence.py /private/original-owner.zip /private/owner-evidence
export HEPTA_OWNER_EVIDENCE_ROOT=/private/owner-evidence
export CARGO_BUILD_JOBS=1
export CARGO_NET_OFFLINE=true
cargo test --offline --locked -- --test-threads=1
cargo run --offline --locked -- "$HEPTA_OWNER_EVIDENCE_ROOT"
```

To persist the full projection, pass `--private-projection /private/projected-owner.json` after the evidence directory. The output is created once with mode 0600 and contains private edit words; keep it out of source control. Standard output contains only the sanitized aggregate receipt.

Cargo dependencies are locked. When a registry package is absent, prepare it once with `cargo fetch --locked` using the official registry and locked checksums; the actual build and functional tests then use `--offline --locked`. The qualification receipt retains two earlier dependency-preparation failures and the successful locked fetch. The test suite requires the actual pinned evidence and has no synthetic fallback. Negative cases mutate copies in memory; original extracted files are never modified.

## Limits and runtime integration point

This is a Linux/Unix archived-file verifier scoped to the pinned F32 pair. It does not generalize the artifact format to F64 or HCSN, implement a model loader, reproduce numerical quality measurements, requalify the norm-budget algorithm, reconstruct optimizer state, or execute production commit/rollback. Historical global budget receipts are preserved and matched. Stored member budget entries have no tensor-name field; their original vector positions, element counts, within-budget flags and requested radii are checked against the corresponding complete request member. There is no separate member-budget vector in the returned owner receipt. Actual member norm arithmetic is not recomputed; new budget qualification remains the original owner's responsibility. The archived journal request digest also commits to original runtime roots/state and the exact five-file compiled implementation. Those original execution inputs are outside the 12-file verifier whitelist. This adapter preserves the SHA-pinned journal digest and checks its manifest/intent/outcome links; it explicitly does not recompute that execution-context digest or claim to validate arbitrary new journals.

A future runtime integration should extend `EvaluationSubject` immediately after successful `read_cohort()`, projecting the owner-returned manifest's complete `request.members` and `patches` plus descriptors and manifest identity. The production version must retain the owner's actual confinement, concurrent-write protections, immutable readback and effect fences; this standalone verifier is not a substitute for that path. The resulting full projection can feed the already-published typed BehaviorContext adapter, whose real loader/context, graph and quality requirements still apply.

All receipts retain `scope_admitted=false`, `quality_admitted=false` and `production_eligible=false`. Successful archive projection is not a claim of an end-to-end model improvement.
