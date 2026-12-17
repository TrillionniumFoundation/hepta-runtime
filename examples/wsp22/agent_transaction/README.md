# One-use trusted validation with durable artifact recovery

This adds a **Python coordinator around existing HIA and native artifact
interfaces**. It does not introduce a second native patch engine, a new HIA
kernel, or a live-model deployment mechanism.

The runtime baselines are deliberately separate:

| Component | Exact baseline | Use here |
| --- | --- | --- |
| Qualified HIA F32 guard, Preview, approved-validator runner | Runtime research `14058d6576df5813d504d92233dab473f72903e9` | Unmodified source and qualified binary identities |
| Native Rust artifact/cohort/guard implementation audit | Runtime main `f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9` | Existing external MCP API contract; no Rust source overlay |
| HIA object emitter | Hepta `4eb5d1242f49745f5bceb2134e2db5f189952478` | Recovered identical original `.o`, `.so`, text and build record |
| Actual parent capture semantics | CI research `391b8d162e131f8292c4172575f457ba9f933031` | Optional actual m1 budget adapter; no new capture or training |

`INTEGRATION.json` lists exact added files and required old dependencies. A main
checkout needs those explicit old example dependencies restored at their pinned
identities. Do not replace current-main Rust modules with research-branch copies.

## The approval boundary

An operator provides an approval document and its SHA-256 outside the agent plan.
It binds one evaluation ID, one absolute journal root, source and candidate
bytes, the exact plan/trust documents, permitted code dependencies, the existing
runner, coordinator implementation, Python executable/NumPy core identity, and
the native backend identity. The same approval cannot be moved to an empty
journal to obtain another evaluation. The native source path and artifact-owner
root are explicit. The plan can only select a subset of the operator mask.

The current implementation is intentionally bounded: one F32 tensor, 1–1024
actual changed words, at most 1 MiB per checkpoint and 64 MiB of transaction
assets. The old Preview further restricts this execution path to the pinned
9,988-byte, 2,379-parameter six-tensor Hepta adapter. Its action head is the
existing ACT/ESCALATE head; this code does not reinterpret it as Call/Put.

The complete candidate bytes are reconstructed from explicit old/new element
bytes before publication. Changed headers or other tensors are refused. Each
native result is independently read in full and checked against the approved
SHA; a tool's `ok`, an agent claim or a “protected” label never grants admission.

## Budget must pass before quality

The approved domain module is `model_validator.py`. It has two entrypoints:

```python
measure_budget(snapshot: bytes, context) -> exact_budget_receipt
measure_quality(snapshot: bytes, context) -> quality_receipt
```

Both observe the **same immutable serialized candidate snapshot inside the
qualified HIA Preview**. `gated_validator.py` is a fixed entrypoint supplied by
the host, and the domain module and all declared private Python helpers have
separate operator-pinned hashes.

Budget receipts must name every approved effective-weight layer, the actual
source/candidate/input hashes, and exact nonnegative squared-norm integers at a
declared common dyadic scale. The host checks each layer and the global sum with
integer arithmetic. The rule is **every layer AND global budget AND the stated
quality rule AND successful private/native recovery**. A global-only violation
also stops before `measure_quality`. Boundary equality follows the approved
`<=` budget rule. Quality additionally needs the pinned metric, dataset hash,
sample count, direction, improvement threshold and strictness; the old runner
recomputes that comparison from finite numeric values.

When `goal.mode` is `unavailable`, quality is not called and acceptance remains
false even after all budget constraints pass. Four historical unlabeled hidden
states are not a quality gate. The adapter `hepta_m1_budget_validator.py` computes
full three-layer configured-parent norms from the actual captured F32 matrices
and the serialized output factors. It first requires its ordinary F32 source
merge to match the pinned Torch capture bit for bit. It does not run a model
forward or measure returns/NDU, and deliberately has no quality implementation.

Approved Python is trusted code, **not an operating-system sandbox**. The domain
implementation must not consume quality data during import or `measure_budget`.
The pins cover supplied code, declared helpers, input bytes, the HIA artifacts,
Python executable and NumPy version/core extension. They are not an attestation
of every standard-library module, shared system library or hostile same-UID
process. Any additional dependency must be reviewed and declared.

## Durable lifecycle

The private journal uses Linux no-replace rename, fsynced files/directories,
no-follow opens, immutable records, and one nonblocking `flock` per evaluation.
The isolated Python worker inherits that lock. Linux parent-death signaling
kills it if its coordinator dies; a successor cannot overlap that worker's
quality reader. This does not create a cross-host distributed transaction or
authorize a validator to spawn independent background work.

Durability across a machine restart requires an operator-selected persistent
filesystem that honors those sync operations. The fault fixtures use temporary
storage and qualify process interruption, not loss of the filesystem itself.
If the authoritative journal for a previously issued approval is lost, its
absence is an unknown history: the operator must not treat a newly created empty
directory as permission to repeat a consumed quality evaluation. This module
cannot reconstruct deleted history from candidate bytes alone.

| Last surviving boundary | Recovery behavior |
| --- | --- |
| Intent, before/after unknown native patch response | Reconcile only the identical original native patch; verify complete candidate bytes; restore and reject |
| `validation_started`, including a lost positive audit | Never run the callback again; restore and reject |
| Native inverse response lost | Retry only the same original artifact ID; verify the complete original-source SHA; reject |
| Completed | Verify retained source/candidate/inverse identities and return history; `candidate_admissible_now` is false |
| Source, candidate, or retained evidence is an unknown third state | Retain evidence, publish no completion/admission, and refuse to overwrite |

An ordinary callback exception takes the recovery path. A tool timeout, process
crash, failed inverse or ENOSPC can leave a pending transaction. There is no
background auto-recovery daemon: the operator resumes the exact intent SHA with
the same pinned code and backend. Failure receipts are append-only where disk
space permits. Failing to write a receipt never fabricates successful rollback.

**Native restore creates a new immutable replica of the original source.**
Neither native artifact creation nor this coordinator changes the original
checkpoint or an incumbent pointer. The HIA mutable image exists only in its
private process and is reversed before returning. Source checks describe the
observed bytes at checks, not a filesystem-wide lock against a concurrent
training producer. Live service adoption, service leases, distributed crash
consensus, optimizer state migration and production rollback remain outside
this module.

## Existing native API adapter

`NativeArtifactBackend` accepts an operator-owned MCP callable or the supplied
controller-local `StdioTransport`. The latter invokes the exact open executable
inode that was hashed, with explicit command arguments, environment and cwd.
It calls `weight_artifact_patch` and `weight_artifact_restore`; it has no Python
substitute for those native methods. The account must be able to read the
native artifact owner directory for independent full-byte verification. A
controller configuration and installed executable must already exist.

```bash
python -B examples/wsp22/agent_transaction/cli.py run \
  --journal /absolute/private-journal \
  --backend /absolute/native-backend.json --backend-sha256 OPERATOR_BACKEND_SHA \
  --approval /absolute/approval.json --approval-sha256 OPERATOR_APPROVAL_SHA \
  --paths /absolute/input-paths.json

python -B examples/wsp22/agent_transaction/cli.py recover \
  --journal /absolute/private-journal \
  --backend /absolute/native-backend.json --backend-sha256 OPERATOR_BACKEND_SHA \
  --evaluation-id ORIGINAL_EVALUATION_ID --intent-sha256 ORIGINAL_INTENT_SHA
```

The backend JSON schema is `hepta.wsp22.native-backend-config.v1` and contains
`command`, `executable_sha256`, `environment`, `cwd`, `artifact_root`, and
optionally `timeout_seconds`. The installed runtime's actual MCP launch argv is
an operator configuration; this module does not guess or rewrite it. Input paths
name source/candidate/trust/plan/validator, named inputs/dependencies and the
runtime root. All data identities are independently constrained by the approval.

## What has actually been verified

`qualification.json` records **22 targeted host-protocol cases**: successful
fixture lifecycle, historical non-admission, approval/journal conflicts, input
and code tamper, support-mask rejection, callback failure, both kinds of native
reply loss, a real process exit after a positive audit, unknown source/candidate
states, real worker parent-death/lock ownership, and actual worker layer/global/
boundary/unavailable/identity gates, and a real MCP fixture that stops reading
after initialization while a 1,024-edit request fills its pipe. Both writes and
reads obey the same bounded transport deadline. Artifact publication and model-quality
values in these tests are explicit fixtures. The tests do not qualify native
Rust execution or establish model quality.

The final fault injects ENOSPC after a verified inverse but before durable
completion. No successful completion is fabricated; recovery rejects without
consuming the quality callback again.

Two additional ownership/receipt cases exercise constructor cleanup after
hardlinked and symlinked locks and reject corrupted historical completion
identity/effect fields. Historical results are identity-checked evidence and
still never grant a new admission.

The same 22 cases were executed again after the original runner-byte correction
described below. `qualification_r3.json` is identical to the original result;
the coordinator and test sources did not change. That receipt covers the host
and explicit fixture cases, while the separate R3 real-m1 audit covers actual
HIA execution using the restored original runner.

`hia_recovery.json` records two original-compiler rebuilds that recovered the
exact previously qualified HIA machine bytes. The original thirteen kernel
qualification classes were not rerun because kernel/source/build identities
are unchanged.

### Actual m1 application, budget measurement and recovery

R2 completed under `M1_BUDGET_LOCK_R2.json`; its original records remain
unchanged. Root's subsequent prepublication byte comparison found that the
local materialization of the old runner contained one extra terminal LF:
17,271 bytes, SHA-256 `d51de20c570f19ae60274fe4254ded354afa12d35945f79e66c0f31d4e3f7e5a`.
It therefore was not byte-identical to the upstream runner, despite identical
Python logic. `runner_restoration.json` preserves this discrepancy. Only that
additional LF was removed. The current file matches the entire original GitHub
content and Git blob `d6904eef7e8973fa9d9f69107c94b7a71f8b217d`: 17,270 bytes,
SHA-256 `daf1acf61a4a31b1781832c21d4690fea201e4f9c3c92169d89f8e8d9ead20ed`.
No upstream dependency is overwritten by this change.

`M1_BUDGET_LOCK_R3.json` froze that corrected runner identity before one
explicitly authorized R3 execution with a separate approval and private
journal. All coordinator, validator, demo, artifact-fixture and original-input
identities were rechecked. The HIA kernel and numerical rules did not change.
The original 2,775,150-byte parent profile snapshot was recovered byte for byte;
it was not captured again. R3 did not consume quality data.

`actual_m1_budget_preview_r3.json` is the current complete public audit, SHA-256
`5eef0ae65cff0fb2bb05c280b7e6c01fe615a05c908412b75e9397fb9f641786`.
The historical R2 audit `actual_m1_budget_preview.json`, SHA-256
`14921ba9790a1d5235224413826dc19f3b4ea7cad28e44a2fe59583fab4a2732`,
continues to bind its original runner and approval.
The real recovered HIA kernel applied the 768 changed `model.scorer.3.A` words
of candidate `b108884bf1d49f80108be2beb8125babba8a38221735f2cf22a723e7d2bf625b`
to a private image and performed one successful reverse operation. The approved
validator observed that exact candidate image and recomputed all three complete
configured-parent effective-matrix distances as integers at scale `2^298`.
Every layer and the global budget passed. The source merge matched the original
Torch capture bit for bit, and both original source and candidate files remained
unchanged.

All exact budget integers in R3 equal the retained R2 values. There were two
real budget-only demonstrations in total, one per declared revision; each
applied and reversed HIA once. Neither invoked model quality.

| Effective layer | Relative L2, displayed approximately | Approved maximum | Exact comparison |
| --- | ---: | ---: | --- |
| `scorer.1` | 0.000308449493 | 0.005 | Pass |
| `scorer.3` | 0.004999498270 | 0.005 | Pass |
| `act_head.2` | 0.001662790762 | 0.005 | Pass |
| Combined | 0.000333381851 | 0.0025 | Pass |

The quality callback was **not called**. The existing runner recorded
`QualityUnavailable`, restored the private image, and returned rejection;
`candidate_admissible_for_offline_review` and `production_admitted` are false.
No model forward, quality data, new selection or holdout was consumed. These
observations qualify the actual HIA/budget integration, not a model-quality
improvement. They also do not turn merged-matrix budgets into a proof of an
arbitrary unmerged floating-point factor execution.

The artifact backend in this particular demonstration is an explicitly labeled
qualification fixture. The journal and private fixture artifacts were staged
on tmpfs; this run does not test machine-restart durability. **Actual native Rust
artifact MCP execution remains a separate evidence obligation**, alongside an
approved end-to-end quality evaluator. `actual_m1_execution_r3.json` records the
current command, frozen preflight identities, exact original runner identity,
exit status and result identity. The corresponding R2 execution record is
retained separately. Neither publishes private checkpoint or profile bytes.

### Relationship to the existing P1 native product

`audit/prior_p1_bridge.md` records the later independent P1 branch at
`c6e41dde28bf828823ee10dca7d09a13af836209`. That branch already places its
bounded F64 native controller, authenticated MCP routes and durable ownership
state in the real Rust module graph. This F32 trusted-validator coordinator
does not claim to be the first native WSP controller or replace that product.
Its separate integration and full-CI obligations are retained in that audit.

## Cloud compute discovery audit

The exact main-branch router contracts read during this work are retained under
`audit/`. The configured Linux worker's installed entrypoint is
`~/.local/bin/hepta-compute evaluate --provider colab|kaggle --accelerator T4|cpu
--timeout SECONDS --json`. Evaluation does not allocate a task. Planning and
execution require one frozen source/request identity and a known installed
worker configuration; eligibility does not mean a device has been allocated.
