# Reviewable agent plans over native checkpoint previews

This host-side runner connects a data-only editing plan to the qualified HIA
F32 preview in `../tensor_preview`. It adds a trust boundary that the byte editor
alone does not provide: an agent's asserted quality or budget result cannot
approve its own candidate. A separately approved validator receives the actual
private candidate snapshot and recomputes the required evidence.

This is **Python orchestration with an HIA parameter kernel**, not a fully native
AI agent, a general circuit-discovery system, or a production deployment service.
The existing qualified tensor-preview sources remain unchanged.

## Trust and plan contract

The operator supplies a trust document and its independently approved SHA-256.
That hash is an input outside the agent plan. Computing a hash of an unreviewed
agent-supplied trust document does not make it approved.

The trust document binds the pinned actual source, parameter-layout profile,
approved validator code, all reference-input byte identities and maximum extents,
allowed tensor/index mask, budget and quality goal. The plan repeats those
identities and rules exactly, names a candidate SHA, and can request only a subset
of the approved mask. An optional `claims` field is ignored for decision-making.
The plan contains no code, commands, paths for new reference inputs, or interpreter
entrypoints. Host-supplied paths are resolved against the approved identities.

Budget rules name the complete set of norm layers, a shared power-of-two scale,
integer reciprocal limits and maximum changed words. Limits of 1/200 and 1/400
express per-layer 0.005 and global 0.0025 respectively. A validator returns each
layer's exact nonnegative integer squared norms at that common scale. The runner
recomputes all individual comparisons and the global sum using Python integers.
A full receipt rejects zero denominators, omitted layers and a different scale or
budget kind.

The quality goal binds a metric, dataset identity, observation count, optimization
direction, minimum improvement and strict/non-strict comparison. The runner
requires finite baseline/candidate values and recomputes the goal comparison.
No `passes` boolean from an agent or validator is authoritative. A trust document
may instead set `goal.mode` to `unavailable`; this permits a necessary-constraint
refusal and can never produce a positive proposal.

## Validator interface

The approved file defines:

```python
def evaluate(snapshot: bytes, context):
    # Read only the provided candidate, source and authenticated input snapshots.
    # Recompute effective-parent norms and the declared quality metric.
    return receipt
```

`snapshot` is obtained from the active private Preview and is hashed before the
call. `context` is recursively immutable and provides `source_bytes`, reference
`inputs` as bytes, the goal, budget and input hashes. The receipt must bind the
actual candidate/source/input identities and contain only the declared schema:
`schema`, `candidate_sha256`, `source_sha256`, `input_sha256`, `budget_kind`,
`norm_scale_power`, `norms` and `quality`. The executable fixture in
`test_boundaries.py` gives the complete shape. The runner snapshots the receipt
as ordinary JSON before deciding; NaN, missing fields, unexpected fields and
non-JSON objects are rejected. Optional `diagnostics` supply supporting evidence
and do not override the comparisons.

The separate `hepta.wsp21.agent-validator-necessary-rejection.v1` schema is a
**negative-only** receipt. It may report a nonempty subset of the approved norm
layers and omits quality. The runner requires at least one exact per-layer budget
failure. It returns `candidate_admissible=false`, `proposed=false`, and leaves
`global_budget_pass` and `goal_pass` null. A partial receipt whose reported layers
all pass is rejected as insufficient; it cannot approve an edit. This is useful
when one necessary constraint already proves refusal and other measurements
are unavailable.

For a future actual-budget m=1 validator, authenticated inputs should include the
configured parent/base or verified head snapshot, the actual norm implementation,
and the frozen quality data/forward identities. It must reconstruct the candidate
from **the passed snapshot**, recompute all three full effective matrices and the
quality metric, and return their evidence. A precomputed result file or a plan's
claimed `full_norm_pass` is not a replacement for that callback. The trust must
also preserve the authorized data phase. This example does not grant access to
unopened selection or test data.

Approved validators are trusted Python code. They are not supplied by the agent
plan and are not an OS sandbox. Their dependency semantics and numerical claims
still require review; hashing code is provenance, not a proof that its mathematics
is correct. The runner records Python/NumPy versions but does not attest the
complete operating system or third-party binary environment.

## Execution and recovery

Before editing, the runner verifies the fixed tensor qualification and copies
the already verified Python, HIA, profile, build record, object and shared-library
bytes into a private runtime directory. Fresh module namespaces load only these
snapshots. A later rebuild of the original path or a stale Python import cannot
silently replace the native implementation being audited.

The approved validator is loaded and invoked **inside** the existing Preview
context. Success, rejection, invalid receipts and validator exceptions all leave
through its native reverse/recovery path. The callback sees immutable bytes, not
the mutable parameter image. The audit records the observed candidate SHA, raw
validator metrics, recomputed comparisons, native events and source recheck.

If a validator changes the source file, the private image is still restored,
the instance is invalidated and no proposal is accepted. The runner does not
overwrite another writer's source-file change. Tests of this case use a temporary
copy of the source, never the actual source file. Validator exception details are
omitted from public audits to avoid accidentally copying private data into errors.

`candidate_admissible` and `proposed` mean only that this named offline contract
passed and recovery/source verification succeeded. `production_admitted` and
`deployment_performed` are always false. There is no persistent parameter commit,
cross-process atomicity, crash-recovery journal or claim of future returns.

## Running a reviewed plan

From the Runtime root, with `inputs.json` an operator-provided name-to-path map:

```sh
python -B -m examples.wsp21.agent_preview.cli \
  --plan /private/plan.json --trust /private/approved_trust.json \
  --trusted-sha256 APPROVED_TRUST_SHA256 \
  --runtime /path/to/HeptaRuntime \
  --source /private/source_adapter.safetensors \
  --candidate /private/candidate.safetensors \
  --validator /private/approved_validator.py \
  --inputs /private/inputs.json --output /private/new_audit.json
```

The audit is a new file and an existing audit is not overwritten. The CLI exits
zero only for an offline proposal. It does not execute any deployment action.

## Boundary qualification

```sh
python -B -m examples.wsp21.agent_preview.test_boundaries \
  --runtime /path/to/HeptaRuntime --source /private/source_adapter.safetensors
```

The qualification covers 17 boundaries: success with the real private snapshot;
agent claims failing to override a quality veto; global-budget rejection; wrong
candidate/validator identities; validator exceptions; NaN or missing receipt data;
a plan attempting to lower the approved goal or expand the approved mask;
a wrong observed snapshot hash; immutable context; an attempted source-file edit;
stale module-cache isolation; and mutation of the original runtime path after the
qualified snapshot has been captured; a necessary-layer veto; and a partial pass
that must never become an acceptance. It does not rerun the 13 native-kernel
categories. The entry point explicitly refuses Python optimization mode because
its qualification assertions must remain active. `optimization_guard.json` records
a targeted `-O` invocation rejected before its nonexistent input paths were read.

These fixtures use a one-ULP private candidate, **raw parameter** squared norms
and a synthetic changed-word-count objective. They exercise protocol decisions,
not the real model's effective-parent norms or quality. `qualification.json` and
`fixture_audit.json` state that limited scope, and the actual pinned source remains
unchanged. The real-budget candidate still needs its separately bound validator.

## Actual checkpoint rejection and recovery

`r18_rejection/` records one executed private preview of the real R18
`direct_m4_r128` adapter. Its approved validator independently reads the actual
candidate bytes passed by Preview, authenticates the parent, base-row snapshot
and provenance, runs the FP32 final head, and reconstructs the full effective
output row relative to the configured parent. That necessary layer constraint
fails: its relative L2 is approximately 307.365905 against the 0.005 limit.
The host independently confirms the failure with exact scaled integer squared
norms, and the native reverse restores the private source image.

The forward covers **four already-used training hidden states**, seven classes
per state, using the CPU NumPy FP32 eight-lane final-head implementation. It does
not rerun the encoder or LayerNorm. The recorded source maximum absolute
difference, `9.5367431640625e-7`, is a source-snapshot boundary comparison; it is
not full-model exact replay or model-quality evidence. The whole global norm and
quality are unmeasured (`null` decision fields), and the candidate is rejected.
This demo does not replace the pending actual-budget m=1 experiment, whose
native preview remains unrun. See `r18_rejection/README.md` for identities,
measurements and the unchanged executed receipt.
