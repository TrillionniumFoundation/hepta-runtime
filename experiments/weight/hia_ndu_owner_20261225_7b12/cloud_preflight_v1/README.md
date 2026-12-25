# Colab allocation preflight owner — prospective patch

This package fixes a specific evidence gap in the installed allocation path.
It does **not** change an installed release, live cloud journal, or historical
request. Its targets are the exact installed sources in SOURCE_AUDIT.json;
the patches are not asserted to match an unrelated Git revision.

## Observed defect

The installed router saved its allocation intent before calling the manager.
The manager performed inventory and resource selection before writing its
first provisioning record. Its outer handler replaced any unclassified
exception with BOOTSTRAP_OPERATION_FAILED.

For the December 25 development shard, retained process output gives allocation
outcome unknown and subsequent PROVISIONING_REQUEST_NOT_FOUND. Current source
and directory checks bind the path and account, but cannot recover the
historical exception or establish continuous custody of a missing record.
There is no claim that network, SDK, storage or authentication failure was the
actual cause. The installed manager also produces no allocation_evidence,
although the router has a strict projection for that field. Existing absence
recovery requires the original provisioning record, not an empty directory.

## Prospective behavior

During a new readiness handshake, the manager creates a private persistent
owner under the existing bootstrap.lock. Its identity includes a random owner
identifier, directory path digest and device/inode, account identity and exact
manager source digest. Legacy records are not assigned this identity.

The router retains that identity in the new plan before any allocation effect.
Its create call supplies the identity digest, which the manager requires for a
new record. Copying the owner file to another physical journal, switching the
account, or changing control source after planning cannot silently bind a
different owner.

The manager writes preflight_pending durably before inventory. A catchable
inventory or selection failure becomes preflight_failed with a fixed stage and
exception class. Exception messages, URLs, tokens, tracebacks, HTTP bodies and
raw stderr are not included. A terminal receipt is returned only after durable
write and complete identity validation.

Successful selection is separately saved as preflight_ready. Immediately
before the one allocation call, the manager persists allocation_unknown,
a dispatch-intent event and runtime_submit_attempts=1. This is the existing
attempt-intent counter; a crash between that write and the call remains unknown.

Same-key reentry into pending, ready-but-interrupted or failed preflight only
observes the record. It never repeats inventory, selection or allocation.
After a dispatch marker, existing observation-only reconciliation applies.
No lock is deleted to recover a crashed process.

The router accepts a failed-preflight certificate only when the original plan,
request, account, physical owner, source, allocation intent, resource contract,
ordered events and exact integer counters match. Later effects, job bindings,
endpoints, kernels, profiles and prior allocation/ownership contradictions are
refused. A valid response records REJECTED / not_dispatched with
resource_released=false. This proves that a new owner stopped before allocation;
it does not assert that a cloud resource was deleted.

## Qualification

The published receipt contains **19 scenario groups and 29 atomic rejection
mutations**. Complete generated manager and router modules execute with real
local journals, fsync, flock and SQLite WAL/FULL. The original private path guard
is loaded from its exact pinned source. The cloud SDK/provider and unrelated
stale-bound modules are explicit fixtures. No live provider or cloud ledger is
changed.

Scenarios cover readiness → plan → execute, both ordinary failure stages,
loss of the first terminal response followed by original-owner reconciliation,
the actual Launcher receipt projection, a successful one-time allocation
fixture, pre/post-commit failures, four actual SIGKILL boundaries, two concurrent
same-key processes, physical owner copying and legacy missing records.
Cold terminal router replay and preflight reentry add no inventory/allocation.

The 29 refusals cover wrong owner/source/account/request/intent/resource/time,
later effects, positive and Boolean/float counters, existing endpoints/profiles,
inserted dispatch events, missing failure evidence, failed persistence,
unrecognized private fields and contradictory prior receipts. Each refusal
leaves the router record unchanged and performs no store write.

## Reproduction and application boundary

Recover the original manage_colab.py and hepta_compute_base.py matching
SOURCE_AUDIT.json, plus its pinned authorize_colab.py and resource_profiles.py,
into this directory. Do not trust same-named files without the hash check.
Run build_preflight_patch.py with --output pointing to a fresh local directory.
It checks both original hashes, embeds the exact same contract in both modules,
compiles the sources and writes exact diffs and a build receipt. It introduces
no unmanifested runtime import.

Run qualify_preflight.py with --patch pointing to that generated directory and
--output to a fresh isolated qualification directory. These tests use synthetic
journals and provider fixtures, not scientific models or live providers.

Application requires reviewed paired, versioned router/control releases,
updated private manifests and dispatcher identity, and installation checks.
Those actions are not performed here. Replacing an installed source alone
would violate existing manifest checks. A future control-code change cannot
silently reinterpret a pending request: retain its original release or refuse
the observation for explicit handling.

## Remaining limits

Authentication and backend construction precede Manager.create. A failure
there, or failure of the first journal write, can still lack a positive terminal
certificate and remains unknown. This patch neither infers absence nor recreates
a missing historical record, retries interrupted preflight, or grants an old
key new allocation authority.

Stage C has a separate lifecycle. Its original scientific owner can atomically
cancel a queued zero-attempt job. The existing close-unstarted command verifies
the account's fixed jobs ledger and holds its dispatch transaction through
endpoint/kernel checks. FIXED_RUNTIME_NOT_FOUND is an endpoint observation
failure; adding --provision-key to that manager command is invalid. Report the
scientific cancel fence, cloud-resource evidence and router reservation state
separately. Neither this patch nor its fixtures close that live request.
