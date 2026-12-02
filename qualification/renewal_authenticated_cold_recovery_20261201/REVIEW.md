# Authenticated cold recovery: source audit and minimum next qualification

Status: **source audit and proposed controls only**. No new process, original checkpoint, graph, solver, model evaluation, crash injection, or recovery request was executed for this review. No runtime or control-plane source was modified.

## 1. Finding

The current Runtime already has a durable full-byte inverse journal and an explicit recovery operation. The immediate gap is a transport-level qualification of recovery after the original server dies. A new default stdio server deliberately receives a new private owner and cannot inherit the former owner's trial. The existing authenticated HTTP transport offers a narrower path: the same verified operator credential, unchanged RuntimeConfig and retained state, and a compatible byte verifier can reconstruct the original authority without accepting an owner supplied by a caller.

The recommended next step is to qualify that existing HTTP path with public manufactured data and actual separate processes. It does **not** require removing owner checks, adding a new numerical method, rebuilding a candidate, or implementing another undo format. Existing stdio attempts cannot retrospectively be converted into credential-bound attempts.

This is a conditional source conclusion, not a claim that authenticated cold recovery has already passed. The completed combined-v2 transaction proved 31 gates on an original checkpoint, same-live-owner recovery after source deletion, and later foreign-owner refusal. It did not kill that owner at the publication boundary or recover through a fresh authenticated transport.

## 2. Exact source and result anchors

The Runtime source inspected here is commit [`72782bc224f14bf827adf6d6b06ae28bfe91282b`](https://github.com/TrillionniumFoundation/hepta-runtime/commit/72782bc224f14bf827adf6d6b06ae28bfe91282b). The files were taken byte-for-byte from the already independently authenticated source archive of the actual root binary: 78,041,454 bytes, SHA-256 `0894b8506cb2a667e1b354d912217eec8ef297be4e48b8944eb21161c7db9c00`. The actual root ELF is 29,189,264 bytes, SHA-256 `4d51ff7a1361b8dac765ff83e9488e36871aa0a8d3bdff716102b8ded086dfb8`. This review only reads those retained sources; it does not execute the ELF.

The independently closed original transaction is [`9ec7bded050e9b75892e2a1ab5caa9e110ec2564`](https://github.com/TrillionniumFoundation/hepta-runtime/tree/9ec7bded050e9b75892e2a1ab5caa9e110ec2564/qualification/renewal_registered_v2_actual_20261201/evidence/actual_20261201). Its original RESULT is 14,796 bytes / `6c3e68a02b5b9b95f2ef7800717e47552239558866ec537ab3ba47887b01cc95`; independent readback is 2,456 bytes / `8eea9d287c957ccac7ea4de4975e4a2ff5e93584238405d56cb1f4b17846f88e`. Its full inverse is byte-identical to the 172,562-byte original gzip `b412cd6743563caaa57d66399c46afdd7394bfd4fe4c964a84e221b3c23ffd24`. These identities anchor the completed result, not a new crash test.

The separate control-plane reference is [`c2c4f6cf05e5179f0acd999e530532caad3cc696`](https://github.com/TrillionniumFoundation/hepta-private-ci/commit/c2c4f6cf05e5179f0acd999e530532caad3cc696), limited to its two-file writer-handoff diff. That change is not Runtime checkpoint recovery evidence.

Full file hashes and reviewed function scopes appear in `SOURCE_REVIEW.json`. Source links below refer to the Runtime commit above.

## 3. Where identity comes from

| Layer | Real code path | Consequence |
|---|---|---|
| Default stdio server | `src/mcp/server.rs::OctofsServer::with_root`; `runtime/search_jobs.rs::new_owner_id` | Each new server receives a fresh 32-byte random owner. Reusing an OS user, attempt ID, working directory, or model hash does not recreate that owner. |
| HTTP admission | `src/main.rs::{load_http_auth,require_http_auth,run_http_server}` | The server reads a private regular credential file, validates the request token with a constant-time hash comparison, rejects an Origin header, and then inserts a nonserialized trusted scope into the request extensions. HTTP binds only to loopback. |
| Stable credential scope | `runtime/caller_scope.rs::AuthenticatedOperatorScope::from_verified_token` | Owner identity is a domain-separated SHA-256 of the verified credential. The same credential is stable across sessions and processes; a different credential is a different owner. |
| Session binding | `runtime/caller_scope.rs::SessionOwnerBinding::{resolve,resolve_parts}` | HTTP requests require the trusted extension; caller headers or request JSON cannot select a fallback owner. A session cannot switch its bound owner after the first call. Default stdio remains unauthenticated and ephemeral. |
| Model authority | `rea_model_session.rs::Scope::current`; `rea_model_session_renewal_trial.rs::Authority::{current,revalidate}` | The owner hash is combined with the complete serialized RuntimeConfig policy digest, credential-bound flag, state path, and configured roots. All must agree with the retained authority. |
| Fixed-B recovery | `weight_artifact_renewal_fixed_b.rs::{load_claim,reconcile_profile}` | The original claim's authority must equal current authority before its scientific status or trial mapping is used. The requested profile must match the charged method. |
| Byte recovery | `weight_artifact_renewal_q147.rs::load`; `weight_artifact_renewal_q147_model.rs::TrialIntent::validate` | The byte journal independently checks authority, original intent/seal, source/transform commitments, and the immutable inverse identity. |

The scope is an **authenticated private operator credential**, not an independently identified human, ChatGPT account, conversation, or OS UID. Operators sharing one credential share this scope. The OS UID and file modes protect the state store; they are not a substitute remote authentication mechanism.

`--auth-token-file` is currently consumed by the HTTP branch in `main.rs`. Supplying that option to a default stdio launch does not turn stdio into a persistent credential-bound owner. A persistent stdio mode would require a separate explicit source change and qualification; it is not the minimum path proposed here.

## 4. Durable recovery already implemented

The existing path is ordered as follows:

1. Fixed-B preparation authenticates the source and computes a semantic attempt ID without numerical computation.
2. Roundtrip reserves a worker and durably writes `renewal-fixed-b-claim.json`, including the authority, method, source commitments, fixed limits, and the fact that the budget is charged. That happens before the numerical worker starts.
3. The completed numerical report and certificate are retained. `renewal-fixed-b-trial.json` maps the original attempt to the byte journal ID and exact intent SHA before any inverse reservation or candidate publication.
4. The Q147 byte path checks the typed prepared candidate, reserves pair capacity, and writes its immutable intent and seal.
5. `weight_artifact_renewal_q147_store.rs::reserve_inverse` writes and fsyncs the complete original gzip and reservation before a candidate publication is attempted. The inverse has its own pre-reserved artifact identity.
6. Candidate publication records its intent and publishes by an exclusive rename under the artifact-store lock.
7. Compensation reads the retained original, checks its complete identity, publishes the exact inverse, reopens it, and requires full-byte equality. Candidate damage is recorded but need not suppress a valid original inverse.
8. An explicit recovery request loads the original journal and calls the same compensation logic. It does not call the source graph builder, head readout, solver, or candidate-selection code.

Immutable records use a temporary private file, file fsync, exclusive rename, directory fsync, and exact readback. The source guarantee assumes the configured filesystem honors those operations and the retained store survives; it does not certify resistance to storage loss or an administrator rewriting private state.

The term **inverse** here means a complete private research artifact containing the original checkpoint. The path explicitly reports `source_modified=false`, `live_pointer_modified=false`, and `promotion=false`. It does not undo an active trader, model-server pointer, optimizer, remote deployment, or authoritative module writer. Those are different effects and need their own target-specific transaction.

## 5. Failure stages and permitted outcomes

| Retained stage after owner death | Existing recovery behavior | What must not be done |
|---|---|---|
| Claim exists; no final execution or trial mapping | `UNKNOWN_NATIVE_PREFIX_NO_RETRY` | Do not rebuild or refund the numerical attempt, even if no final candidate was saved. |
| Execution explicitly failed; no publication mapping | `NATIVE_COMPUTE_FAILED_NO_PUBLICATION` | Do not relaunch the same charged attempt. |
| Execution complete; trial/publication not admitted | `COMPILED_NO_PUBLICATION` where the existing records establish that state | Do not turn compilation into a published candidate during recovery. |
| Byte intent and inverse reserved; no candidate publication attempt | Existing byte logic can report `ABORTED_BEFORE_PUBLICATION` | Do not manufacture a success or publish the candidate later. |
| Candidate publication was attempted and original reservation remains intact | Reconcile publication, then publish/read back the pre-reserved exact original inverse | Do not recompute the candidate, use the damaged candidate as the sole source of original bytes, or require the deleted source capsule. |
| Candidate bytes damaged but original reservation valid | `RESTORED_WITH_UNVERIFIED_CANDIDATE` can preserve successful inverse verification | Do not relabel candidate quality as verified. |
| Required inverse reservation absent or invalid | `UNKNOWN_INVERSE_REQUIRED` or an explicit admission/read error; preserve the prefix | Do not infer recovery from an old receipt, refill the original from an unbound path, or bypass the byte check. |
| Inverse complete; acknowledgement was lost | Same journal returns the retained consistent outcome after revalidation | Do not allocate another semantic attempt or candidate. |
| Wrong credential, new default stdio owner, changed policy, or changed required profile | Refuse authority/method before compensation or disclosure | Do not rewrite the original authority, impersonate it from JSON, or adopt a journal based on its public hash. |

Malformed or torn metadata does not always produce one of the named status strings; an error remains an error. In particular, a directory existing is not evidence that its intent or inverse reservation became durable. The controller must preserve such errors as incomplete/unknown rather than translate them to success.

There are two compatibility boundaries. The saved Fixed-B numerical commitment is validated as a historical versioned record without rerunning its mathematics. Separately, `TrialIntent::validate` and the byte verifier require the current `weight_renewal_q147::implementation()` to equal the transform's byte/radius source hash. That hash covers `weight_renewal_q147.rs` and `weight_renewal_q147_norm.rs`. Therefore the initial cold test should use the exact qualified ELF. An arbitrary later release that changes those byte modules is not automatically a compatible recovery binary; a future version dispatcher must retain the original verifier rather than delete this check.

## 6. Concurrency and handoff

The request handler resolves the transport authority and obtains effect admission before invoking the session-weight route. `cohort::retained_transaction` retains the worker permit and effect fence in an independently spawned task, so cancellation of the response future does not drop those guards while the original transaction continues.

`weight_artifact.rs::lock_store` holds a cross-process exclusive flock on the artifact-store directory. A second compensation attempt must wait or fail with a bounded busy outcome. It must not declare the former writer dead from a timeout. For the proposed crash control, the external owner must kill and reap only its own deliberately created process, then independently confirm the owned process tree is empty before starting the successor.

When the administrator enables `HEPTA_EFFECT_OWNER_FENCE_REQUIRED=1`, each effect must pass the same private fence directory, owner record, state-root identity, and allowed admitting phase. A shared lock spans the admitted work; an administrative exclusive handoff waits for the original work. Unconfigured legacy mode returns an empty fence permit and is explicitly not qualified for owner transfer. The recovery route is also subject to current effect admission: a frozen or mismatched fence refuses it. Do not add a secret compensation bypass around that fence in this task.

The existing fence distinguishes controller generations such as `v4` and `v11`; the authenticated operator scope is a separate axis. A same-token HTTP reconnect is not itself an administrative generation transfer. The minimum proposed test holds the controller-generation record and RuntimeConfig fixed and changes only the server process/session after an externally confirmed death.

The separate control-plane commit `c2c4f6c...` correctly rejects rollback when either active or predecessor ABI needs a writer handoff, before changing topology. It no longer supplies a regression-evidence digest as a handoff digest. This is the right boundary for a future live activator, but it is not evidence that the current Runtime private-artifact inverse changes a live writer. A future live rollback would additionally need explicit authorization, the current writer lease/epoch, exact active-target identity or compare-and-swap, a real handoff receipt, and durable publication/reconciliation of that target.

## 7. What existing controls actually cover

The source contains `renewal_q147_sigkill_cold_inverse_full_quota_foreign_owner_and_ack_replay`. It really kills and waits for a child after candidate publication, removes the original source, fills capacity, verifies a full inverse, tests foreign authority and an incorrect intent, and exercises a lost acknowledgement. Its child obtains authority through `Authority::fixture_identity("original-q147-fixture-owner")`. Reusing that test string across processes proves the lower byte-journal mechanism under a fixed fixture authority. It does not exercise real HTTP authentication, a fresh stdio identity, or the registered Fixed-B route under a new transport.

Other already-present source controls cover trusted scope stability, forged HTTP-header rejection, private token constraints, the actual token middleware over a local HTTP connection, retained ownership after response cancellation, damaged candidate recovery, and a missing inverse. They are useful prior component coverage; this review neither reruns them nor asserts a new test result for them.

The original combined-v2 31-gate result adds a different level: actual source-bound graph/candidate/byte publication, same-live-owner source-deletion recovery, and a genuine foreign stdio owner refusal. Neither body of evidence alone closes the joined authenticated cold-crash path.

## 8. Minimum implementation and controls

### 8.1 Production source

Prefer **no production change** for the first qualification. Use the existing loopback HTTP authentication, same qualified root ELF, same state root and full RuntimeConfig, existing configured fence, and `renewal_fixed_b_recover` with only the original profile and attempt ID. Do not introduce a request-level owner field, a credential copied from another host, an alternate verifier, or an inheritance flag.

A small trusted controller may persist a create-only recovery obligation before an authorized roundtrip. It records a fixed protocol/ELF/config commitment, original profile and attempt ID, retained original-byte commitment, owned process identity, receipt destinations, and whether the initial command was dispatched. It contains no token and grants no authority. After a confirmed death it may invoke only the original recovery operation under the same locally provisioned credential; it must never fall back to prepare/roundtrip. This is controller bookkeeping for an already existing inverse journal, not a replacement journal or a license to enumerate another owner's state.

No automatic startup scan of all private journals is necessary. An explicit frozen list of this controller's own obligations is sufficient. A missing mapping, stale state, token rotation, policy change, busy/live writer, or uncertain death leaves the obligation unresolved.

### 8.2 New public controls

`CONTROL_PLAN.json` proposes three joined controls, each with a unique manufactured namespace and bounded owned processes. They target gaps not covered by the completed mathematical or byte-core gates:

1. **Authenticated cold compensation.** A real authenticated local transport derives authority, the existing byte writer publishes a manufactured candidate, a test-only pause signals the already durable publication, and the external owner kills/reaps that owned server. A fresh server with the same private credential/config resumes only recovery after source deletion. Full original bytes and original journal identity must match, with no numerical worker or candidate republishing.
2. **Non-inheritance and current admission.** A new default stdio session, a different valid credential, a changed RuntimeConfig, and an excluded/frozen fence cannot expose or compensate the original journal. Caller-supplied owner/auth fields remain invalid. Missing/wrong HTTP credentials fail at the real middleware. Rejection must preserve every retained artifact and authority record.
3. **Live owner and acknowledgement boundary.** While the original retained writer still exists, the store lock/fence prevents an overlapping recovery publication. After confirmed termination, the same credential may finish one inverse; an intentionally lost recovery acknowledgement is reconciled by the same operation without another candidate or altered final bytes. These are one declared recovery and its idempotent readback, not a scientific retry.

Manufactured candidate construction can remain behind a `cfg(test)` fixture boundary. The actual auth middleware, scope resolver, `Authority::current`, journal writer, and recovery path must remain the real implementations. Calling `Authority::fixture_identity`, accepting a supplied owner, fabricating a successful journal, or invoking a copied recovery algorithm would invalidate the joined-control claim. A test-only fixture endpoint is not a production MCP endpoint and must not appear in the production schema or ELF. If that fixture cannot be routed through the production registered Fixed-B recovery handler without forging its typed proof, report the control as Q147 byte recovery plus transport identity only; do not label it registered Fixed-B cold recovery.

To close that final registration-specific gap without an original model, a separate test-only seam may use an existing checked manufactured Fixed-B source and the real compiler/typed candidate path, then invoke the unchanged recovery route. The seam and any new public-data computation require their own frozen source and explicit counts. They must not disable production source authentication. This is a concrete remaining fixture-design condition, not an assertion that such a test already exists.

Use the already qualified process owner for lifecycle capture. Save the original requests, every complete response/error, byte journals and artifacts, process start identities, actual wait4/reap records, cleanup observations, and full archive readback. Preserve negative outcomes. Component arithmetic tests, the five original-graph parity run, and the 31-gate original transaction need no repeat.

### 8.3 Authority and claims after a successful control

A successful joined public control would qualify authenticated cold **research artifact compensation** for its source, credential mode, storage profile, crash point, and fixture. It would not authorize adoption, another operator, a different credential or policy, source recomputation, a live model switch, arbitrary code upgrades, or cold recovery of a previous ephemeral stdio attempt. A claim about an original checkpoint under cold crash would still require a separately authorized, frozen original transaction; no such execution is requested or performed by this review.

## 9. Open items and shortest dependency chain

The shortest chain is: freeze the bounded joined-control fixture and transport owner → independently review the auth/authority seam → compile only the necessary control entry → execute the three new controls once → independently read the complete process/journal/byte evidence → state the exact qualified recovery scope.

Only after that result should a requirement for default-stdio continuity or live-pointer rollback be evaluated. Those are distinct product semantics. Stable operator credential continuity can be added explicitly if required; a dead anonymous stdio owner's authority cannot safely be reconstructed from public hashes or possession of its private journal. Live rollback additionally needs writer handoff, which neither a good model certificate nor a restored gzip supplies.

All current scientific limits remain unchanged: the combined-v2 original transaction is a one-graph research result; the independently read fresh-prefix quality failure remains a failure; cold recovery is not yet qualified; production adoption remains false.

## 11. Concrete minimum first control

The current executable proposal is in `completed_http/`. It reuses the already built release binary and its public F32 session-weight route. One new 2-by-2 fixture transaction is completed and verified before the original HTTP process receives SIGTERM and is fully reaped. A new valid foreign credential is refused, then a newly created HTTP process using the original credential reconciles the same completed journal twice after deletion of the workspace source. The retained session snapshot remains necessary. The protocol freezes the complete fixture bytes, all source, bounded resources and raw request/response retention. It is DRAFT and has not executed.

This first control deliberately has a narrower scope than the three prospective qualification branches described above: it qualifies neither a real Fixed-B checkpoint cold transaction nor interruption at a publication boundary. The release failure hooks are `cfg(test)` only. No timing-based SIGKILL control is used. The original five-graph/31-gate results are not repeated. Successful execution would entail five tiny public F32 readouts, and those costs will be retained; it is not described as zero computation.
