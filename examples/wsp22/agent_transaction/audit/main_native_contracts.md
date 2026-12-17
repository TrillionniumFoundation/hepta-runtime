# Existing native owners and the remaining validator gap

Audit pin: Runtime main
[`f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9`](https://github.com/TrillionniumFoundation/hepta-runtime/tree/f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9),
tree `c52e55d943cded2de5147a31327e250ba5d5fc24`.
These are source/API observations, not a new execution qualification.

## Native artifact owner

[`src/mcp/weight_artifact.rs`](https://github.com/TrillionniumFoundation/hepta-runtime/blob/f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9/src/mcp/weight_artifact.rs)
already owns `weight-artifacts-v1`: complete-source SHA, exact old/new element
bytes, a separate candidate, reverse manifest, verified readback, fsynced
publication, a shared store lock and idempotent reuse. Patch supports 1–1024
F32/F16/BF16 edits to one tensor and streams models up to 2 GiB. Restore checks
the candidate/manifest and publishes a new artifact whose full SHA equals the
original parent. It does not overwrite source/candidate files or activate a
model. The `wa1_` receipt explicitly says behavior was not evaluated and the
artifact is not production eligible. Artifact publication is Linux-specific.

## Native cohort and fixed-row journals already exist

[`weight_artifact_cohort.rs`](https://github.com/TrillionniumFoundation/hepta-runtime/blob/f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9/src/mcp/weight_artifact_cohort.rs)
reuses that artifact owner. It binds a stable request ID, source and five
identity commitments (code, tensor map, data manifest, objective and dependency
manifest), supports up to 32 tensors with 1,024 total changes, exact update-norm
budgets, explicit training-state policy, a persistent cohort journal and native
inverse publication. Its norm is an update of the declared stored parameters;
it must not be silently substituted for Hepta's configured-parent effective
matrix norm. Owner fencing covers publication that can outlive an RPC waiter.

[`weight_guard_journal.rs`](https://github.com/TrillionniumFoundation/hepta-runtime/blob/f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9/src/mcp/weight_guard_journal.rs)
already persists immutable intent/candidate/completion/failure records for the
fixed native F32 linear guard. A repeated completed request recomputes its guard
semantics; an interrupted request reconciles and restores, then rejects.
The fixed guard evaluates bounded linear rows and counterfactual action values,
not an arbitrary resident network or a full trajectory-level NDU objective.
The source's named implementation hashes also explicitly stop short of claiming
the complete execution closure. Older documentation saying that this guard has
no durable journal is stale relative to the audited main source.

## Read sessions are not deployment transactions

[`rea_model_session.rs`](https://github.com/TrillionniumFoundation/hepta-runtime/blob/f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9/src/mcp/rea_model_session.rs)
provides owner/policy-bound immutable model views with bounded reads. Runtime
state paths are not an alternate workspace read capability. A session is not an
incumbent pointer, a service lease or permission to adopt a candidate.

## Why this increment is separate

This increment supplies a separately approved domain validator, actual
serialized candidate/input/code commitments, a budget-before-quality rule, and
a durable one-use quality boundary for the previously qualified 2,379-F32
Preview. It adds those host responsibilities without replacing the main-branch
native artifact store or fixed native guard. This audit is limited to the exact
main commit above. Other research branches already contain native WSP
controllers and candidate-transaction work; this is not a claim to be the first
native WSP controller or a claim that those branches lack such mechanisms.

This execution recovered the old HIA machine bytes and ran new host fault
injections. It did not execute the current native Rust MCP artifact pair.
The advertised connector exposed `h_weight_artifact_patch`,
`h_weight_artifact_restore`, `h_weight_linear_forward`, `rea_inspect_model` and
`rea_model_session_*`. The main server also registers cohort/guard methods,
but those were not exposed under the same connector inventory at inspection.
A single read-only attempt to locate the controller workdir returned
`Mac readonly operation exceeded its 30000 millisecond deadline`; no global
workdir, configuration or controller file was changed. Actual native replay
requires a valid installed Linux controller and its authorized workspace path.

The new host journal does not constitute live model rollback. Its successful
recovery consists of verified native inverse publication and reversal/disposal
of the private HIA image. Production adoption still needs an independently
authorized service owner and complete quality/retention evidence.
