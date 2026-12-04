# Prospective native Reset roundtrip qualification

Base: read-only guard PR #376, commit
`050d736c409bb09147ec37cbcc2b3728fd7a2501`. The existing exact scalar theorem,
producer, original certificate and scalar word are held fixed. This work changes
the effect lifecycle, not model quality or the mathematical objective.

## Intended finite contract

One explicit original 76-byte scalar patch, one bounded fixed-law proof request,
and the exact compiled roundtrip implementation identity. The operation uses the
existing immutable artifact publisher and inverse publisher. The read-only
checker consumes owner-opened bytes, not the requested replacement word.

The same retained task holds the existing Reset worker permit and execution-owner
fence from before admission until compensation and durable completion finish.
The proof has one 30-second cooperative budget. Expiration refuses the proof;
it must not cancel a publication/inverse worker or release its owner lease.
Compensation uses its explicitly separate bounded readback budget. Caller
cancellation detaches only the reply. No active pointer or source is overwritten.

The existing `weight-guard-journal-v1` descriptor, flock, exclusive publication,
quota and immutable record primitives are reused without relaxing their limits.
The canonical Reset intent has its own schema/source identity and fits the
existing 1 MiB record cap. Candidate identity is derived inside the artifact
owner before publishing so recovery does not rely on receiving a successful
publication response. A completed request must reauthenticate retained actual
artifacts; deleted completed artifacts must not be silently regenerated.

Ordinary proof failure still runs the inverse. A prior incomplete intent is
always an interrupted/rejected result even if a fresh proof would pass. Recovery
is explicit same-request reconciliation in a fresh process, not an unqualified
background daemon. Missing/corrupt inputs, quota refusal, failed compensation or
journal failure must never produce acceptance or a verified-recovery claim.

## Required observations

1. Correct candidate: actual owner byte proof, automatic inverse and complete
   original 76-byte/hash equality in one native RPC.
2. Rebound bad gap and wrong actual replacement word: rejected proof, native
   compensation without a second client restore RPC.
3. Repeated completed request: no new artifact count; actual candidate and inverse
   reauthenticated. Tampered/missing completed artifacts fail closed.
4. Cancelled caller: worker capacity and effect-owner fence stay held until the
   actual native operation, including compensation, terminates.
5. Real SIGKILL of an exclusively owned test process at persisted boundaries:
   after intent, after candidate publication before its record, after the
   candidate record/before compensation, after inverse publication before
   completion, and after completion. A fresh process repeats the identical
   request; the parent checks actual durable records, artifacts and original
   bytes. These tests are separate from Drop/cancellation observations.
6. Recovery negative controls: missing/changed source, corrupted candidate or
   inverse, missing completed artifact, quota or journal tampering. Preserve
   original failure and recovery error separately.

Use the complete Runtime lib with targeted nextest in isolated processes, then
the actual full CLI over stdio. Keep original test failures and superseded
attempts; do not infer a test result from compilation. Production failpoints
are forbidden: the deterministic pause hooks exist only under `cfg(test)`.
Actual stdio lifecycle qualification and test-binary SIGKILL qualification have
separate binary identities and scopes.

## Budget and claims

ROG isolated source/target, one CPU, nice 19, compiler cap at most 6 GiB with
observed host headroom; task-local TMPDIR. No GPU or training is needed. The
small fixture tests and stdio run should finish in seconds; outer qualification
jobs are bounded, and waits are not experiments. Full repository exact-head and
merge gates remain CI obligations.

All outcomes keep production eligibility, incumbent adoption, market-law
authentication and active-model modification false. A restored immutable
artifact is not a claim that a serving model was rolled back. Same-UID privileged
tampering, physical power-loss storage guarantees and cross-version journal
migration remain outside this qualification.
