# Native HIA observation completion

This component connects the successful private observation boundary to the existing
HIA audit event, retained append worker, retained observation value, and original
pretty serializer. It does not register `process_read` or `process_status` and
does not claim that the current public executable has been rebuilt with this
component. The private C carrier is qualified separately from the production
native prefix, which still needs its mechanical integration.

## Original contract

The authority is the complete `src/mcp/runtime/jobs.rs` source at the published
`c83e97657bfc838aa9ab783acbf01d4ed8be6d25` tree, SHA256
`821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204`.
The original `prepare_audit_at` and `retain_observation_after_audit` functions
are extracted without editing their bodies. The comparison uses the repository's
configured `serde_json` with `float_roundtrip` and `raw_value`, the pinned lock
entries, and the actual fixed Rust 1.95 compiler and standard library inputs.

The dispatcher supplies a successful `PJOGR001` preflight and an already
canonical remote `serde_json::Value`. This boundary does not decode JSON a
second time and does not turn an observation error into a completion event.
The preflight's typed parameters and recorded host/job identity must agree.

The HIA continuation performs the following sequence:

1. Query operation 6 on the dispatcher's installed configuration capability.
2. Obtain the original realtime clock result and derive the event timestamp.
3. Ask the existing HIA completion owner for the frozen audit event.
4. Submit the root and event bytes once to the actual retained append worker.
5. Await that same worker's complete append result.
6. Ask the existing completion owner to retain or normalize the remote value.
7. Run the original HIA pretty serializer over that value.

Configuration or append admission failure retains the observation with the
original audit-unavailable verdict. A successful object preserves unknown keys;
`audit_recorded` is overwritten. Failure adds or replaces `audit_warning`, while
success preserves an existing remote `audit_warning`. A non-object observation
still receives its completion audit before it becomes the original invalid
remote observation response. That fallback does not acquire `audit_warning`.
Pretty JSON bytes, including whitespace, escaping, numbers and key order, are
compared against the original implementation.

## Continuations and ownership

`PJOFSQ01` is a private envelope with a 64-byte header, the complete successful
preflight and the canonical value. Child actions use the existing continuation
adapter with `PJOFSA01` at workspace offset 256. Completed child output can be
delivered again after growth without repeating the child or its side effects.

The carrier copies both input spans before it releases their borrows. Its first
poll completes synchronous configuration, clock and event preparation and audit
submission without yielding at a pure child boundary. `WAIT` means that the
actual retained audit worker is pending. This preserves the original absence of
an await between `prepare_audit` and `spawn_blocking` ownership transfer.

Dropping a request before its first poll performs no effect. Dropping it after
submission only detaches the reply; it does not cancel the worker, reset its
append continuation, alter its frozen event or submit it again. Directory
preparation, binding checks, append, actual sync and lease release remain under
the previously qualified HIA worker and append owners. A sync error preserves
the original possibility of a partially written audit line and reports the
audit as unavailable.

The clock effect returns an explicit failure bit, errno, signed seconds and
nanoseconds. Failure with errno zero remains a failure. A pre-epoch timestamp
becomes zero, while a nonnegative millisecond value above the serializer's u64
range fails before audit submission. The millisecond multiplication is checked
without truncating a u128 value into u64.

## Construction and qualification

`build_observation_finish.py` regenerates exactly the two authored files and
compiles the finish, completion and pretty images through
`CurrentServiceCompiler`. It admits the complete retained audit construction,
its ten HIA components, source tuple, mechanical projection, libraries and
single shared statx cell. It compares the fixed compiler's full cold authority
and physically rereads all recorded inputs at the end.

`qualify_observation_finish.py` runs the original 92-row completion corpus.
Rows rejected during original JSON decoding are explicitly marked as occurring
before this private boundary; they are not counted as native completion calls.
The requested and recorded identities are normalized to the same host/job
because the real preceding `check_ref` establishes that condition. Fourteen
additional controls cover refusal, explicit clock failures, timestamp limits,
delivery without reexecution and malformed private frames. These are distinct
coverage domains, not an additive public tool coverage total.

`qualify_observation_finish_physical.py` drives the real finish carrier and the
actual retained append service on the persistent `/home` filesystem. Four
production scenarios cover object retention, non-object normalization,
directory failure and cancellation before effects. Three separately observed
scenarios detach before directory work, detach at the actual sync boundary, and
inject a sync error while preserving the partial line. The observer is built
as a separate test-only object. The production object has no observer hook.

The original five-second completion/cleanup and three-second barrier bounds
remain unchanged. The first raw run exposed an incorrect field index in its
private preflight fixture. The first observed physical run supplied an identity
where the observer API expected a continuation token. Both failed outputs are
retained. Only those fixtures changed; the HIA sources, all three compiled
images and the production finish carrier were unchanged for the final runs.

The qualification records complete compiler/source/artifact bindings, the
actual oracle executable and its standard-library inputs, all command streams,
and terminal rereads. It uses the reviewed helper qualification support for
fixed toolchain custody; that source is an explicit pinned dependency.

An independent review also identified two missing physical qualification input
bindings: the actual `cc` selected by the observed constructor and the root file
used to refuse directory creation. The revised physical qualifier binds the
construction's compiler, records and rereads the actual PATH-selected compiler
without changing the original constructor arguments, and captures that root
file before the operation. A fresh physical run qualifies this revised
verification source; the earlier reports and publication remain unchanged.

Reproduction uses fresh output directories:

```sh
python -I -B tests/hia_native/public_process_observation/build_observation_finish.py \
  --runtime RUNTIME --hepta COMPILER_6056 --cold FULL_COLD_JSON \
  --audit-build RETAINED_AUDIT_BUILD --output FRESH_NATIVE
python -I -B tests/hia_native/public_process_observation/qualify_observation_finish.py \
  --runtime RUNTIME --hepta COMPILER_6056 --cold FULL_COLD_JSON \
  --native FRESH_NATIVE --audit-build RETAINED_AUDIT_BUILD --output FRESH_RAW
python -I -B tests/hia_native/public_process_observation/qualify_observation_finish_physical.py \
  --runtime RUNTIME --hepta COMPILER_6056 --cold FULL_COLD_JSON \
  --native FRESH_NATIVE --audit-build RETAINED_AUDIT_BUILD \
  --original FRESH_RAW --output FRESH_PHYSICAL
python -I -B tests/hia_native/public_process_observation/qualify_observation_finish_physical.py \
  --runtime RUNTIME --hepta COMPILER_6056 --cold FULL_COLD_JSON \
  --native FRESH_NATIVE --audit-build RETAINED_AUDIT_BUILD \
  --original FRESH_RAW --observed --output FRESH_OBSERVED
```

The physical controls intentionally use a fixed-root configuration callback and
a successful private preflight fixture. Their reports retain
`installed_configuration_query_qualified: false` and
`installed_public_route_qualified: false`. The new installed-config assembly
bridge and its separate mechanical controls are not included in this component's
qualification. A true installed configuration query, default direct/status
helper connection, production native graph and real CI-derived SSH actor remain
separate required work before public closure or old-stack removal.
