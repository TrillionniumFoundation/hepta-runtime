# Native no-submission completion follow-up

Parent patch commit: 9a04df7fb1a1b6ea467ba8d8a90c5aa634a1f3fc.
This follow-up is NOT covered by that commit's queued CI run 47738062213.

## Concrete gap

The owner can publish a hepta.cancel-before-launch.v1 fence with no worker submitted.
native::cancel_request previously rejected that result string, and native::observe_terminal_output required a real exit_code / launch_nonce / durable stream witness.
NativeTerminalOutput cannot truthfully represent a never-submitted job.
Actual in-repository consumers are HIA execute, REA read/cancel, and native_output_probe.
The remote START controller version actually deployed remains unproven; no live deployment is included.

## Additive API and consumption

- NativeRequestCompletion::{ProcessOutput(NativeTerminalOutput), PrelaunchCancelled(NativePrelaunchCancellation)}.
- observe_request_completion uses the existing original-request lookup and page APIs only.
- NativePrelaunchCancellation has private fields and no deserialize/public constructor. It has job_id, matches_request, fence_nonce and protocol accessors, but no exit/output APIs.
- Existing observe_terminal_output retains its actual-process-only type and fails explicitly on prelaunch cancellation, directing callers to the new completion API.
- cancel_request_with_receipt distinguishes ProcessAcknowledged (nonterminal) from the opaque prelaunch witness. Existing cancel_request remains a compatibility Result<()> wrapper.
- HIA consumes the new completion enum and produces its existing schema's rejected response, HIA_CANCELLED_BEFORE_LAUNCH, retry_action=stop, original operation retained, no domain result/report.
- REA consumes it for read and cancel, with exit_code:null, process_succeeded:false, workload_submitted:false, output_available:false. No fake empty log or scratch-cleanup proof.
- native_output_probe consumes both variants.

## Binding and non-submission proof

Original lookup must retain observation_only=true/reused=true/retried_launch=false/launch=null.
Existing validate_job binds configured host/target/state-root/mode and canonical full request digest/args/cwd/env-key view.
Prelaunch decoder additionally requires non-jobctl original job, canonical original unit, full lowercase SHA256, matching original job ID/directory/unit/digest, protocol, nonce, cancelled state/outcome, authoritative/confirmed flags, workload_submitted=false and automatic_retry=false.
A prelaunch claim carrying exit/launch/output/log/cleanup witness fields is rejected instead of being interpreted as process success.
Read-only completion authenticates the same original record and identical fence twice, makes zero log reads and never invokes start.
A missing/changed/replaced/unavailable final observation does not yield a witness.
Cancellation ACK is accepted only after original lookup binding plus all receipt bindings. The owner retained ACK now includes its already-validated job_dir/unit (previously stripped), enabling independent native checks.
Existing process terminal validation remains unchanged.

## Required tests and gates

New meaningful Rust tests cover no-log prelaunch completion, two observations, changed final fence, malformed/mixed proofs, original payload binding before cancellation, typed ACK vs true process terminal distinction, and existing HIA/REA schema consumption.
Existing process output tests remain intact; new native paths use a no-launch injection seam.
No new dependency, permission, workflow, timeout or gate change.
Source review/rustfmt are not Cargo execution. The new final commit requires its own existing full workflow. Old CI queued status is not a pass.

## Scope

No original unknown job replay; no production service update; no old local or remote receipt edit.
A cancellation refusal or unknown outcome is not proof that a pending original launch was prevented.
This adds typed consumption within hepta-runtime, not a claim that every external HIA/FinalUse embedding has been qualified.

## Producer qualification correction from parent review

The initial owner patch had no durable evidence identifying the actual original START helper. Testing one main-pinned legacy START does not establish every deployed/in-flight producer's compatibility. That version cannot safely issue a no-submission certificate for arbitrary historical unknown jobs.

This follow-up persists optional start_protocol and start_template_sha256 in newly created non-jobctl pending records BEFORE launch. The digest covers the complete injected START Python template, including private directory and lock/fence helpers. Launch verifies the actual code against its original persisted pin before transport submission. These fields are not model-controlled ProcessStartParams; original unknown records are never upgraded/backfilled.

Only a supported, exact original producer pin can select the prelaunch-aware status/cancel scripts or admit a prelaunch ACK. Missing/unknown producer metadata selects original bound-request status/cancel: an existing request keeps normal owner observation/cancellation; absent request remains unknown and creates no fence. Pooled status has separate fixed legacy/qualified command caches selected from the original record, not caller arguments. Native prelaunch proof also requires the qualified original producer.

Remote helper constants are unchanged; qualification is enforced at each actual owner dispatch path. Existing 21 Python races are helper-protocol tests, not evidence qualifying arbitrary deployed producers. New Rust tests cover exact template hash, borrowed record decoding, absence-preserving legacy serialization, no backfill, unsupported-producer route refusal, model pin-field refusal and separate pooled script selection. Full Cargo results are still pending.

Original unknown jobs 1a24e309bf9-e37d-15aac, 1a24e2dcf95-e37d-15a86 and 1a24e612084-e37d-15e48 do NOT gain this certificate. Their original producer has not been proven or retroactively tagged.
