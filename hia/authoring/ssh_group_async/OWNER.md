# Per-request original-group continuation

This boundary removes the blocking physical group loop from a reusable group
owner. It calls the unchanged `native/ssh_original_group.hepta` image. HIA still
selects the negative original process-group signal, original-PID `WNOHANG`
wait, at-most-10 ms delay, failure result, and the first three-second deadline.
The assembly implements only the selected actual Linux effect and transports
its receipt. It does not fork, create threads, reconnect, call a blocking wait,
or loop in `nanosleep`. It has no mutable global storage or libc dependency.

This source is not yet wired into the public master or capture hub. The older
private master capsule still has its original blocking group loop. That
capsule's qualification is not a qualification of this new bridge or of a
public replacement. This profile retains the exact D3 compiler identity;
current D5 qualification is a separate obligation.

The recorded ai395 execution in
`tests/hia_native/ssh_group_async/evidence/execution/report.json` passed with
69 actual original children, 337 complete HIA calls and twelve rejected
evidence mutations. The separate saved-artifact reader replayed the same
337 calls with zero kernel applications. These are D3 group-continuation
results, with all public, D5 and production qualification flags still false.

## Trusted capability ABI

`bridge.h` defines the embedding ABI. JSON cannot supply these pointers. The
embedding owner retains the admitted code, zeroed 2048-byte state and original
96-byte physical child together until the complete parent releases custody.
The first 80 child bytes preserve the existing master child object. The new
trailer stores a persistent group-owner capability at byte 80 and the original
generation at byte 88. A distinct workspace cannot acquire that child, even
after a failed cleanup; this prevents replacing the workspace to obtain a new
three-second budget. The public spawn provider must allocate and initialize
the complete 96-byte object before using this API.

`ssh_group_async_start` admits the exact 128-byte original HIA request and
claims the physical child. It has no signal, wait or timer effect.
`ssh_group_async_step` performs at most one selected HIA effect and returns:

| Return | Owner action |
| --- | --- |
| 0 | Read the original 160-byte HIA terminal result. Failure does not release an unreaped child. |
| 1 | Register the original timerfd and resume after readiness; an early resume is safe. |
| 2 | Schedule another continuation. |
| -16 | Another operation or workspace owns this exact state/child. |
| -22 | Reject the mismatched capability or API extent. |
| -71 | Retain custody and propagate a physical/protocol fault to the parent. |

`ssh_group_async_view` copies a 224-byte snapshot. Its return is the stored
status; status 3 is a retained physical/protocol fault, with the errno in the
snapshot. Its first 64 bytes contain `HSGAP001`, state, child, generation,
status, timerfd, HIA sequence and error. The last 160 bytes contain the exact
latest HIA output. A terminal view has timerfd `UINT64_MAX`.

The state serializes operations with a per-state atomic lock. The owner must
not close or substitute the child's descriptors, reuse its memory, or change
its generation while the lease is held. An unrecoverable negative return
does not authorize freeing the child, starting another process or silently
retiring a caller. The public parent must retain the request through its
terminal reply and freeze/join obligations.

## Real timer receipt and unchanged deadline

A delay effect creates a `CLOCK_MONOTONIC` nonblocking, close-on-exec timerfd
when necessary and arms it with an absolute time calculated from the actual
clock and HIA-selected delay. The continuation returns immediately. Only an
actual successful eight-byte read with a positive expiration count generates
a successful HIA delay receipt. `EAGAIN` and `EINTR` leave the same effect,
sequence, HIA workspace and output unchanged. An observed clock value alone
never stands in for expiration. A real creation/settime error is returned as
the original negative syscall errno. A terminal HIA result closes an owned
timerfd once.

`ssh_group_async_restart` uses the same HIA workspace and exact original
child. The original HIA restart operation retains its first deadline. It does
not grant another three seconds, replace the PID or clear prior wait failure.
Invalid native requests fail closed; physical/protocol faults retain the
original capability for the embedding parent's explicit handling.

## Qualification boundary

`build.py` verifies the original master's manifest, complete source and image
against the explicit D3 generation and source/image pins. It produces a
separate HIA-plus-assembly shared object with no imported symbols and a C
qualification executable. C creates the private original children, runs the
event loop and inspects results; it is not part of the runtime object.

`qualify.py` executes 32 original isolated children concurrently, verifies
actual timerfd expiration and early-read non-acknowledgement, and executes a
second set of 32 with the private fixture's original soft `RLIMIT_NOFILE`
temporarily set to zero. The resulting real `EMFILE` is acknowledged to HIA;
the original limit is restored and the same child/workspace is retried under
its original deadline. Distinct workspace claims are refused before and
after terminal results. Another case supplies one child actually reaped by
the fixture before admission. Four independent originals run under strace
to verify negative original-group signals and exclusively nonblocking
original-PID waits. The traced case does not claim timer coverage when
tracing causes the children to exit before the first wait.

Each actual HIA invocation emits a complete optional before/after record:
128 input, 256 workspace and 160 output bytes, plus header/serial. The
qualification replays every pure HIA call and rejects twelve explicit native
or physical evidence mutations. `read.py` independently reopens the saved
artifacts and replays the complete native byte transitions and saved trace
without executing a signal, wait, timer or application. The optional journal
callback is used only by qualification; public embedding must not install a
blocking observer in the scheduler.

Remaining public obligations are per-request master/root/spawn continuations,
endpoint admission, the original caller cancellation object before queue
commit, the complete parent caller future, hub effect scheduling and D5
qualification of the complete selected graph. This component closes the
physical group continuation only; it does not count as a new public tool,
production takeover, complete Unix master replacement or permission to
remove the retained implementation.
