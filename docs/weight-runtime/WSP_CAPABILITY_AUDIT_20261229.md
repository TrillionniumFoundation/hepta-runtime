# Weight-space programming capability audit — 2026-12-29

The source baseline is `28bcc3cf2a51cd0614c21a414a2e81b784299f82`, with the
FirstPassageMass patch described in [its contract](FIRST_PASSAGE_MASS.md).
This audit separates implemented source, tools exposed in the current ChatGPT
session, independent HIA components and an installed native business route.
One category does not establish the others.

## Inspect, plan, edit, validate and recover

| Stage | Source entry | Actual implementation and boundary |
| --- | --- | --- |
| Immutable model inspection | `rea_model_session_open/query/read/list`, `src/mcp/rea_model_session*` | Native retained model snapshots, tensor metadata and bounded bytes. This does not identify a causal circuit or execute an arbitrary graph. |
| Model probes and interventions | `weight_open/call/status/read/close`, `src/mcp/weight.rs`, `workers/weight/` | Configured resident Python/PyTorch providers under Rust process and request ownership. `weight_call` has typed inspect/probe/intervene/analyze/patch/seal/query operations. A native Rust socket client does not replace the model worker with HIA. |
| Proximal parameter proposal | `weight_linear_ridge_plan`, `src/mcp/weight_ridge.rs`, `weight_trust_region.rs` | Rust F64 weighted ridge, augmented-QR fallback and optional joint L2 trust region. Explicit supervised targets remain training information. At most 64 features, 2,048 rows and 8 outputs; no full 768-wide optimizer. |
| Finite-horizon value planning | `weight_bellman_plan`, `src/mcp/weight_bellman.rs` | Rust finite-DAG dynamic programming over the caller's law. Six fixed action slots, up to 4,096 states. It neither establishes the true environment law nor edits a model. |
| Single-tensor edit | `weight_artifact_patch`, `src/mcp/weight_artifact.rs` | Native immutable safetensors artifact, original full SHA and exact old element bytes. Current source supports F64/F32/F16/BF16, up to 1,024 edits and a 2 GiB source cap. |
| Coordinated edit | `weight_cohort_patch/restore`, `src/mcp/weight_artifact_cohort.rs` | One immutable checkpoint candidate for 1–32 tensors and up to 1,024 total edits, shared and per-member norm budgets and source/data/objective identities. No optimizer-state migration or production adoption. |
| Bounded forward | `weight_linear_forward`, `src/mcp/weight_forward.rs` | Rust F32 linear layer, at most 64 input rows and 4,096 dimensions. This can evaluate a 768-wide head within the other limits, although the ridge planner cannot directly optimize all its coordinates. |
| Semantic replay | `weight_semantic_replay`, `src/mcp/weight_semantic.rs`, `weight_semantic/lib.rs` | One fixed renewal **endpoint** profile with 85 inputs and 49 hidden coefficients. Uses supplied transition tables, current-at-due observations and sensor-only repair. It is not a generic first-passage/reset engine or general NDU solver. |
| Fixed-row acceptance | `weight_guarded_linear_patch`, `src/mcp/weight_guard.rs` | Rust score improvement plus independent declared constraints. This patch adds three-channel first-exit conservation; head rows still need an independently justified task meaning and evaluation population. |
| Durable evaluation and recovery | `src/mcp/weight_guard_journal.rs` | Named-source and request-bound intents, reauthenticated completed results, explicit interrupted recovery and automatic inverse-artifact publication. A failed recovery remains unverified. No active production pointer is changed. |
| HIA code lifecycle | `hia_context/artifact/candidate/inspect/verify/emit/evaluate/adopt/rollback` | Lifecycle of HIA **programs**. Program admission, code generation or rollback is not by itself model-parameter adoption or model-state restoration. |

The explicit 64-feature ridge limit is a material integration boundary. A
768-dimensional model requires either an independently bound low-dimensional
edit subspace or a qualified larger planner. Raising a dimension constant alone
does not establish memory/work bounds, numerical stability, constraint
feasibility or equivalence to the full optimization problem.

## Current session tool projection

The session registry exposed `weight_artifact_patch`, `weight_artifact_restore`
and `weight_linear_forward`, together with the four REA model-session tools and
HIA code-lifecycle tools. It did not expose the source's ridge, cohort, semantic,
guard or six resident-weight tools. This is an observation of the current app
projection, not proof that every unavailable method is absent from the installed
server. In particular, the resident tools are normally hidden when no
`weight_workers` profile is configured.

There is a source/advertised-contract difference worth preserving: current source
advertises F64 artifact elements, while the session's artifact-patch description
advertised F32/F16/BF16. No F64 operation should be inferred to work on that
connection merely because current source supports it. Discover and qualify the
actual selected implementation before using a wider dtype contract.

## What is actually HIA

The new `hia/native/weight_first_passage_mass.hepta` is a real HIA implementation,
compiled by the direct backend to an x86-64 shared ELF and executed against the
actual Rust helper on 60,250 cases. The public guard still calls its Rust helper;
the independent HIA artifact is not currently selected by that business route.

The existing HIA weight-profile components include
`hia/native/public_weight_profiles_gateway.hepta` and
`hia/native/weight_profiles_value.hepta`. Their checked-in composition records
both state `public_route_qualified: false`. They describe profile discovery and
rendering, not a qualified end-to-end model editor. Their route status must not
be upgraded on the strength of a successful scalar mass test.

The live `hia_describe` manifest was also read through its issued artifact,
SHA-256 `e9525cc95adda2b6a3600f56c1f710dad75708733dfd114104622cf754a68e53`.
It identifies the direct backend as
`b657c65daaf6932af8847853e0952514b5ea973421d827917ef54504b2f52e98`, matching
the backend used for the component qualification. Its selected worker and
assembly frontend are hosted Python; `whole_worker_self_hosted`,
`native_assembly_core_selected` and `whole_native_delivery_qualified` are false.
Discovery permits target execution under the selected profile but does not
execute or authorize a target by itself.

The live independent native-refinement profiles cover either one unsigned
acyclic function or two to four reachable straight-line scalar functions under
explicit size and path limits. The six-function soft-float mass kernel is outside
those profiles. Its differential execution result is not a universal refinement
proof and does not silently expand the installed proof contract.

Existing experiment packages also contain HIA NDU decision, policy, readout,
patch and owner components. Each has its own frozen input, arithmetic, host and
qualification scope. Combining their names or collecting earlier passing
reports is not a new combined native execution result.

## Smallest meaningful native-route integration

A genuine next increment should replace only the mass-constraint evaluator
inside the existing guarded-edit owner, while leaving checkpoint ownership and
recovery with their established implementation. Its minimum obligations are:

1. Add a fixed native batch ABI: at most 64 rows of four binary64 words, with a
   status vector and first failing row. The numerical input payload is at most
   2,048 bytes, excluding identities and framing. Preserve the scalar arithmetic
   and status contract; allow no caller-selected executable.
2. Bind this batch to the exact parent/candidate checkpoint, selected tensor,
   actual forward results, column map and objective request. Caller-authored
   “passed” flags or unrelated row hashes cannot replace executed outputs.
3. Select an installed immutable HIA image through a validated runtime profile,
   with source, artifact, ABI and target identities. Invoke it through the
   existing durable job owner. A Rust result substituted after native failure
   cannot be reported as HIA execution.
4. Extend the guard journal's named implementation binding and retained job
   identity. On uncertainty, observe the original invocation; do not create a
   replacement identity to obtain a more favorable result.
5. Qualify the actual public request path on valid, violating and malformed
   batches, exact retry, wrong artifact/source identity, stale parent, timeout,
   process interruption and inverse-patch restoration. Check every restored
   source byte. Keep state-upgrade and old-journal recovery distinct.

The likely code boundary is `src/mcp/weight_guard.rs` plus its journal, a
dedicated native evaluator/provider module, the runtime profile schema and
`src/mcp/server.rs` contract. The HIA component belongs beside the current mass
kernel. `src/mcp/weight_native.rs` currently implements the resident-worker socket
client; it is not already a general HIA numerical evaluator and should not be
treated as one.

This increment needs no GPU for its mass arithmetic. Its expensive parts are
compilation and qualification of the actual owner/transport route, not the
64 scalar decisions. No measured integration wall time or model-quality gain is
claimed before those runs. A component-only differential test is insufficient
to set `public_route_qualified=true`.

## Remaining system work

Autonomous WSP still needs a checkpoint-specific tensor/activation map, causal
localization controls, a constrained proposal with all dependencies represented,
full-policy or full-model execution, task-appropriate fresh evaluation, matched
training/editor/model-call cost accounting and an explicit active-model owner.
First-passage dynamics, reset propagation, Call/Put event interpretation,
posterior calibration and nonlinear NDU composition require separate semantic
contracts. Correct local probability conservation is necessary for the intended
three-event head and does not establish those whole-system properties.
