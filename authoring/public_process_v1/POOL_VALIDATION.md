# Retained validation worker and owner components

`pool_validation.pseudo` authors the retained validation state machine into
`public_process_pool_validation_v1.hepta`. The HIA program selects admission,
deadline checks, lease transitions, result selection, owner acceptance, and
freeze effects. `pool_validation_carrier.c` holds the private state, schedules
real blocking threads, observes monotonic time and the actual stop cell, and
executes the returned effects. It does not compare file stamps or hashes.

This component does not install a public observation pool. Full `Profile`
configuration, fixed-system-program resolution, agent identity, private socket
root, child custody, and startup publication are separate owners. The callbacks
are private verifier capabilities supplied by that owning service; they are not
a caller-provided configuration snapshot. Qualification of the retained work
and individual file verifier does not qualify those other owners.

## Original authority

The source author binds the complete original
`ssh_observation_validation.rs`, `ssh_observation_activity.rs`, and
`ssh_observation_pool.rs`, as well as the existing HIA source authoring
primitives. The separate original test builder copies complete original profile,
validation, activity, and both test files without changing their method bodies.
It verifies every listed original test ID. Its configuration stub always refuses
configuration access, so its scope remains the original functions exercised by
those tests.

The original `Workers::run` wrapper is test-only. Correspondingly, the production
C `hia_pool_validation_finish` always enters the Core owner-thread check, a
second full verifier call, the boundary verifier, and final current checks.
The no-owner-work wrapper is exposed only by the separately built test carrier.
There is no production boolean parameter that skips Core owner acceptance.

## Custody and cancellation

The HIA-owned activity count is incremented before work is scheduled. There is
no activity-based admission limit. The mechanical executor permits up to 512
blocking threads; additional original work remains
queued with its lease. The observed carrier can select one blocking thread to
exercise the original queued-work boundary.

| Phase when the caller disappears | Native result |
| --- | --- |
| Queued or running worker | Remove the waiter; retain the original work and activity lease. Do not freeze merely because the waiter disappeared. |
| Completed worker result, not consumed | Freeze before releasing its retained lease. |
| Returned owner ticket, not finished | Freeze before releasing its retained lease. |
| Synchronous owner acceptance | The owner stack retains the ticket through the complete check. An error or actual thread unwind freezes and releases it. |
| Ticket already successfully consumed | No lease remains. Later agent-await cancellation belongs to the separate profile-check owner. |

A late worker error or success whose waiter has disappeared still drops the
original Completion authority and freezes the owner. The shutdown drain waits
for the actual count to reach zero, including queued work, running work,
completed results, and returned owner tickets. A waiter timeout does not release
an original worker that is still blocked.

The C executor's cleanup record is volatile across the POSIX cancellation
unwind. This preserves the actual current ticket and lock state when a blocking
thread terminates without returning. Its ordinary C reference counts manage
memory only; HIA decides whether the authority lease or registry ticket may
retire. The stop cell is never cleared or replaced.

## Private continuation ABI

The caller holds one opaque process-local owner. Ticket handles contain an
owner generation and a non-reused ticket number. The carrier looks up a handle
under the owning mutex before touching ticket memory. A stop-cell identity and
owner generation are bound into every HIA continuation. No user request carries
an arbitrary workspace, owner pointer, or stop cell.

The private request is `HPOVQ001`, followed by fifteen little-endian u64 words:
operation, owner generation, ticket number, current monotonic nanoseconds low
and high, observed stop bit, actual Linux TID, original deadline low and high
(admission only), child status, zero, child-diagnostic length, zero, actual stop
identity, and zero. The variable child diagnostic follows the 128-byte header.
Deadline values are absolute u128 monotonic nanoseconds throughout; no boundary
refreshes the original deadline.

| Operation | Purpose |
| --- | --- |
| 0 | Initialize the fresh owner with its actual lifetime TID and stop identity. |
| 1 | Admit original work and its lease before scheduling. |
| 2 | Recheck the original deadline and stop before a queued worker starts. |
| 3 | Complete the actual worker callback and its post-check. |
| 4 | Drop the caller according to the actual retained-work phase. |
| 5 | Select a ready worker result before the stop and timer alternatives. |
| 6, 7 | Generic original OwnerTicket test wrapper; not exposed by the production carrier. |
| 10 | Freeze the owner without resetting or replacing its stop identity. |
| 11 | Drain observation: pending while any original authority lease remains. |
| 12 | Observe the current native activity and stop state. |
| 13 | Complete an actually discarded, unscheduled worker closure. |
| 14 | Begin Core acceptance: current check, actual owner TID, second complete read. |
| 15 | Accept the second complete-read callback and request fresh boundaries. |
| 16 | Accept boundaries and apply Core's final cancellation/deadline check. |
| 17 | Apply OwnerTicket's final independent current check and consume success. |
| 18 | Check the same current ticket within a verifier callback. |

The fixed workspace prefix is 64 bytes for the owner and 192 bytes for the
ticket. Exact variable diagnostic bytes follow at offset 256. Per-ticket
workspaces grow without replaying a successful callback. The owner prefix is
moved only from the one real owner while its mutex is held. All frame, phase,
identity, and reserved-field validation precedes mutation.

Responses have `HPOVR001` and a 96-byte fixed header containing operation,
status, effect bits, ticket, error class, diagnostic length, activity count,
phase, original deadline low/high, and owner generation. Exact child error bytes
follow. STOP, IDLE notification, UNLINK, ENQUEUE, and WAKE are separate effects.
The carrier sets stop before notifying waiters of an idle or terminal result.
It never fabricates a successful result after a framing or allocation failure.

All native return values are observed as u64. `0xffffffff` rejects malformed
input without output or workspace mutation; `0xfffffffe` refuses an output
shorter than the growth header. `0xffffffd0` returns `HGRWS002`, growth kind,
required capacity, and zero. Growth writes only its 32-byte response and does
not mutate retained state. Unknown or replayed ticket phases are rejected.

## Construction and qualification

`build_pool_validation.py` authors the HIA source, uses the existing
`CurrentServiceCompiler` with its complete native-cold admission, and records
the actual source, image, compiler, native manifest, C compiler, and both
carrier libraries. Existing staged source and composition, when present, must
be reproduced byte for byte.

`build_pool_validation_oracle.py` uses the fixed Rust 1.95.0 toolchain and a
locked original test manifest. `qualify_pool_validation.py` verifies that
reference's original source, executable, test IDs, and completed logs; then it
runs real native threads and callbacks. It covers all twelve original worker
test scenarios, actual worker and owner thread termination, foreign owner TID,
stale handles, u128 deadline boundaries, full-u64 return rejection, and guarded
malformed/growth frames.

The file-boundary cases invoke the already admitted HIA file verifier with the
actual retained owner's stop cell and deadline. Worker and owner each read and
hash every byte. They exercise replacement, permissions, hard links, and an
existing shared mapping that changes a partial tail between those two reads.
Test-only stamp rebasing isolates content verification exactly as the original
tests do; production pins are never rebased. A successful case records two
complete reads followed by a distinct fresh identity check.

The native queued-work fixture counts its occupying validation task; the
original Rust fixture uses a raw Tokio occupying task with no Activity lease.
The test explicitly accounts for that additional retained authority. Panic
comparison checks actual termination, freeze, and release order; task-ID text
from different thread executors is not claimed to be identical.

Reports retain the original reference scope and the native component scope
separately. Failed development attempts remain evidence, and are not counted
as passing gates or public-route qualification.
