# Scoped current-absence reconciliation

This change adds one evidence-based exit from an unresolved Colab allocation.
It does not allocate, bind, release, switch accounts, or retry an original POST.

## Preserved behavior

The resource-profile contracts, admission limits, and existing readiness/create
blockers remain in force. An unrelated admitted, allocation-unknown, or
release-unknown record still blocks new admission. The retained older release's
unconditional readiness behavior is deliberately not copied.

A same-key create or reconcile after retirement returns the original terminal
record without a new provider call. The original key cannot be reused for a new
allocation. The terminal label is revalidated against its complete scoped proof
on read, readiness, and when a new create examines existing retired records.

## Evidence contract

Retirement applies only to the original allocation-unknown record: one integer
runtime submission, zero integer kernel/release submissions, explicitly false
runtime/kernel ownership, and no endpoint, kernel, session, or profile binding.
Booleans and float-valued counters cannot stand in for integers.

Each observation separately calls the installed SDK for a typed
GetAssignmentResponse, the account assignment list, and the consumption count.
The response must echo the original notebook identity, variant, and accelerator.
The requested shape remains part of the bound GET arguments: this SDK response
does not echo shape, and the receipt says so. Both account-wide counts must be
integer zero, and the assignment list must be empty.

The evidence binds the original request key, normalized authenticated account
identity, notebook UUID, complete requested specification, and resource-contract
digest. It has a closed schema and strict boolean/count types. One read window
is at most 60 seconds; current evidence must be no more than 60 seconds old.
A previous observation must have the same scope, remain within 600 seconds, and
complete before the next observation starts. Completion times must differ by
at least 2 seconds. A malformed, conflicting, interrupted, or stale observation
cannot complete a pair. There is no polling or sleep loop in the implementation.

The request must be at least 300 seconds and at most 366 days old. This is a
stability condition, not evidence of provider termination. Waiting alone never
retires a request.

## Meaning and limits

The resulting allocation_absent record states that the current, scoped absence
checks passed. Its historical_allocation_outcome remains unknown; it explicitly
does not prove that a prior POST never succeeded, or that an arbitrarily delayed
provider mutation is impossible. The helper makes three sequential provider proof reads. A normal full
reconcile first makes one additional assignment GET, so a normal two-round
pair costs eight reads in total. These are not an atomic provider snapshot. The two rounds are separate provider reads,
not independent statistical samples or a cryptographic provider attestation.

This is a conservative operational absence rule under the installed SDK's
typed-response and current-inventory contracts. It is not a proof of historical
execution failure. An uncertain request is never resubmitted after retirement;
new work still passes the unchanged new-request inventory and resource gates.

## Source and qualification scope

The patch starts from source commit
30ec7cd96657644d10e25d3169537df2b2299594. Its baseline manage_colab.py SHA-256 is
d3b3c1b2d4c9b97c91fdea34597cf097cad71b353f239071f12f3ca200af2e46.
The narrowly reused retained implementation has SHA-256
18a6903c7af0c3908eee6c90912dfabea750df78c37660ab690b9f5086bcad0a;
its permissive readiness/admission changes are excluded.

The new unittest module has 18 manufactured methods, with fixed branch,
identity, schema, time, resource-contract, and terminal-proof controls.
Its SDK objects are explicit manufactured types; no account authorization,
provider request, credential read, allocation, model call, or GPU use occurs.
A separate owner must record the actual execution result and source identity.
Source review and manufactured controls do not claim that this patch is
installed or that any real allocation-unknown record has been retired.

## Completed offline qualification

The frozen source was executed once: 18 test methods, 70 controls, no errors,
failures, skips or retries. Combined owner/reaped-child CPU was 0.154074 seconds;
wall time was 0.368277645 seconds. No provider call, credential read, cloud
allocation, model execution, original-journal update or active-source change
occurred. The full child result SHA-256 is
23893f6a9cf783c60a542081af02eb35c46e4fb5b147ae167bac2439d4c370f7;
the owner result SHA-256 is
cd73c214a338e42694939201517f3d79cd45059fb0d29d1e7b00e7a8690a6c63.
These results qualify the manufactured contract, not real provider consistency
or any installation or historical allocation outcome.
