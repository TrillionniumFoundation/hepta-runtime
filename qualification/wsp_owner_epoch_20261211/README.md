# Isolated adapter owner with epoch-fenced publication

This change closes a specific storage gap between an independently evaluated
weight artifact and an isolated model pointer. It adds Linux Rust code to
`src/weight_owner.rs` and `src/weight_owner_store.rs`, exported by the existing
library. It does not register an MCP tool, attach to the running Trader trainer,
publish a production model, or claim a model-quality improvement.

Base: `TrillionniumFoundation/hepta-runtime`
`0cb5f5a35f295d63d4fb070d6fdea6ff9875d02c`.
Research branch: `research/wsp-owner-epoch-20261211-1231`.

## Why this addition is distinct

The existing `src/mcp/weight_guard.rs` and `weight_guard_journal.rs` authenticate
source/candidate artifacts and retain durable guard receipts. Their shadow
operation changes no live pointer. The prior contrast experiment also restores
a shadow file after rejection and supports an explicit interrupted-run recovery.
Those are useful artifact mechanisms; neither owns an inference generation or
fences optimizer/cache state against a later publication.

The new owner creates its own private directory and retains complete immutable
model artifacts. Its manifest includes an epoch, exact model/encoder/schema/
decoder/objective identities, the previous binding and a transition identity.
It operates on opaque bounded artifacts; format parsing and actual forward
compatibility are required of the independent evaluator, not inferred from a
valid hash.

## Executed qualification

On ai395, with Rust 1.95.0, the final implementation passed these recorded gates:

| Gate | Result |
| --- | --- |
| Behavioral qualification, one test thread | 8 passed, 0 failed |
| Same qualification, eight test threads | 8 passed, 0 failed |
| Qualification all-target clippy, `-D warnings` | exit 0 |
| Actual runtime library, locked all-features check | exit 0 |
| Actual runtime library, locked no-default-features check | exit 0 |

The qualification compiles the **same** `../../src/weight_owner.rs` used by the
runtime library, not a reimplementation. `evidence/validation.json` records
commands, exit codes, timings and log hashes. The standalone lockfile is retained.
This is targeted module qualification plus actual library compilation in both
feature configurations. The full all-target nextest/release/CI suite has not
been run, and the cross-repository host adapter is not included in these counts.

The tests pin actual pocket4 parent and trained-child safetensors bytes; identities
are documented in `fixtures/README.md`. Those model files are not committed.
The non-model semantic fields and accepting/rejecting evaluators are explicit
mechanism fixtures. They provide no evidence that the trained child or any edit
has improved economics, calibration, or NDU.

The eight tests cover:

1. Parent → child → parent publication with epochs 1 → 2 → 3, immutable old
   inference snapshots, invalidated cache/optimizer tokens, and stale-generation
   rejection after the same parent bytes return.
2. A quality-rejection verdict and malformed evidence leave the pointer unchanged;
   completed transactions cannot be completed a second time.
3. Changes to any dataset, evaluator program, metric, cost or semantic binding
   reject the retained transaction rather than reusing its receipt.
4. Competing prepared edits and a stale rollback cannot overwrite a later epoch.
5. Corrupted candidate bytes and a modified current-manifest epoch are rejected.
6. A real child process is terminated with SIGKILL at each of three durable
   boundaries. Reopening the owner recovers the expected state and clears pending
   intent without an ABA generation reuse.
7. Two actual processes compete for the same predecessor; exactly one publishes.
8. A rollback to anything other than the complete immediate predecessor binding,
   or a candidate with the wrong byte hash, cannot be staged.

An earlier parallel run exposed transient lock retention when another thread
spawns a process between flock acquisition and file close. The directory guard
now explicitly unlocks before closing its descriptor, so a short-lived inherited
open description does not retain custody. Both serial and parallel tests then
passed. Initial compiler errors and this failed run are not counted as successes.

## Publication and recovery contract

`prepare` validates the expected snapshot and full candidate/context bindings,
persists the candidate and immutable intent, and returns `EvaluationBinding`.
The caller evaluates the exact immutable candidate outside the publication lock.
`complete` reacquires the same process-shared directory lock, authenticates the
retained intent and both model artifacts, compares the complete predecessor
snapshot, and asks the trusted `WeightEvaluationAuthority` for a verdict.

A rejection records its outcome without moving the pointer. Acceptance creates
the next epoch, persists a write-ahead intent, atomically replaces the current
manifest, persists the outcome, and removes the pending record. File and directory
sync operations establish each reported durable boundary. Incomplete stage files
are never read as model artifacts or records.

| Observed interruption point | Reopen result |
| --- | --- |
| Durable intent, pointer still at parent | Parent epoch 1; interrupted-before-publication outcome |
| Child pointer durable, outcome absent | Exact parent restored as epoch 3; interrupted-and-restored outcome |
| Applied outcome durable, pending cleanup incomplete | Child epoch 2 remains; applied outcome retained |

Recovery refuses to overwrite an unexpected newer or corrupted current manifest.
It authenticates the retained transaction and its exact allowed successor states.
History lookup returns the historical outcome, which is deliberately distinct
from the currently active snapshot.

An evaluation verifier receives the entire `EvaluationBinding`, including the
transaction, predecessor snapshot, candidate semantic binding, dataset, evaluator
program, metric schema, cost model and transition kind. Callers cannot reuse a
receipt after modifying any of those fields. Hashes establish byte equality;
the authority implementation must establish independent provenance, role
separation, current trust/expiry and applicable host authorization.

## Cache and optimizer state

`DerivedStateToken` names the complete snapshot digest and explicitly distinguishes
forward-cache from optimizer-state use. `validate_derived_state` checks both and
returns the exact pinned model bytes from that same validation. The host must
execute with that returned snapshot, rather than validate and then reopen a
mutable pathname. Existing requests can continue to use their already pinned
old model bytes. Any newly published or restored epoch invalidates old tokens,
even if the model bytes are again identical.

This is a conservative fence, not a migration of Adam moments or an integrated
trainer implementation. The embedding host must retain tokens with actual cached
tensors/optimizer state, discard or reconstruct mismatched state, and submit any
derived update using the exact expected snapshot. The live pocket4 trainer has
not been changed to enforce this contract.

## Existing independent-evaluation types

`host_adapter/verified_self_evolution.rs` is a concrete source adapter against
`hepta-private-ci` main `ec70fb3a26f3639112c0467bbd89fc0006bdef36`, whose APIs are in
`codex-rs/hepta-intelligence-eval/src/self_evolution_selection.rs`.
It consumes `VerifiedSelfEvolutionSelectionV1` and
`VerifiedSelfEvolutionRollbackV1`, calls `revalidate_current` with trusted current
time, and checks model identities, dataset/objective relationships and generation
relationships. It uses the verified token digest as evidence, not a caller hash.

That source file is deliberately outside the compiled runtime module. The native
runtime repository does not depend on the private-ci workspace. The original
qualification did not compile its dependency closure. The later sibling
`../wsp_verified_owner_bridge_20261211/` now compiles this exact adapter against
the real pinned crates and exercises genuine signed opaque-token refusal paths.
It retains the separate host implementation and runtime integration boundary.
The two mandatory capabilities remain explicit:

- `FullFrozenOwnerPlanVerifier` verifies that the authenticated frozen plan binds
  the complete owner tuple and actual evaluation semantics. Existing tokens bind
  a CrossFoldPlan digest but do not expose every owner field; comparing an arbitrary
  hash is insufficient to establish this relationship.
- `FinalOwnerUseVerifier` checks the independently pinned owner scope and current
  use authorization. Existing VerifiedSelfEvolution tokens explicitly grant no
  model or external effect on their own.

For Hepta NDU, the frozen evaluator program must recompute all continuation Q
values under the candidate, use the declared cumulative-cost state and utility
clipping order, and evaluate actual induced actions. A small affine residual or
a fixed-future-Q action test cannot substitute for that procedure. The owner is
agnostic to the scoring method and cannot infer those semantics from digest names.

## Boundaries and remaining gates

The 64 MiB artifact cap supports the actual 9–10 KiB adapters tested here. The
643,835,514-byte frozen base is outside this profile. Streaming full-base ownership
and its memory/durability qualification remain separate work.

The root directory must be private, non-symlinked, and stable. Files are regular,
single-link, private files opened with no-follow flags; model bytes are fully
rehash-checked. All cooperating publishers use the directory lock. This is not
a claim of confinement against a hostile same-user ancestor rename, arbitrary
rewrites of the whole trusted journal, filesystem rollback, or a malicious host.
Descriptor-relative hostile-path qualification remains open.

Actual process death was tested. Physical power interruption, disk-controller
failure, network filesystems and loss of the storage medium were not tested.
The implementation assumes an ordinary local filesystem honoring sync and rename.

Rollback only targets the complete immediate predecessor binding. It does not
remove an arbitrary middle patch by subtracting its delta. A future middle-patch
removal feature must preserve original programs/proposals, restore the unaffected
prefix, replay surviving programs in order under pinned numerical/evidence/admission
rules, and revalidate every resulting admission. Disjoint write sets alone do not
prove that later activations, evidence or ownership are independent.

No live training process, model pointer, optimizer, existing dirty worktree,
release configuration or deployed service was modified.

## Reproduce

Use Linux with Rust 1.95.0. Obtain the two pinned files through the authorized
checkpoint channel and place them under this package's `fixtures/` directory.
From the repository root:

```sh
cargo +1.95.0 test --locked --manifest-path qualification/wsp_owner_epoch_20261211/Cargo.toml -- --test-threads 1
cargo +1.95.0 clippy --locked --manifest-path qualification/wsp_owner_epoch_20261211/Cargo.toml --all-targets -- -D warnings
cargo +1.95.0 check --locked --lib --all-features
cargo +1.95.0 check --locked --lib --no-default-features
```

The fixture authorizer in `src/probe.rs` is only a process-failure test helper.
It must not be exposed as an Agent tool or reused as an economic evaluator.

Raw test output has blank final lines. LOG_NORMALIZATION.json records their removal for the repository whitespace gate, both hashes, and the exact suffix that reconstructs each original output. Test contents and exit codes are unchanged.

## Frozen-base identity schema v2

The current source requires `WeightBinding.frozen_base`: SHA256 of the complete base artifact, including encoder, scorer, and ACT weights. It is separate from the mutable adapter hash. The host must additionally bind tokenizer/configuration, exact serialization and token/input sequence, and program/numerical environment through the encoder/decoder and frozen evaluation-plan identities. An adapter-only transition cannot change the frozen base.

The actual fixture base identity is `9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204`, covering 643,835,514 bytes. The authorized pocket4 host verified that full-file identity. The owner retains the identity and does not load or store those base bytes. A real loader must still verify its actual base content before using an owner snapshot.

The original published logs in this directory describe schema v1 at their recorded historical commits. They do not validate the new schema. New regression evidence is in `../wsp_frozen_base_identity_20261211/`. Missing `frozen_base` is rejected; there is no implicit upgrade or default base. The genesis domain and basis compilation profile advance to v2, and old owner stores require an explicit host-reviewed migration rather than being reopened under new assumptions.
