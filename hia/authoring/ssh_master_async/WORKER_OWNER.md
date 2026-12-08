# Owned blocking root worker

The worker keeps one original root continuation, code address and input slot.
The owner must retain the worker, root and admitted code until successful join.
No public request supplies those native addresses. The root becomes exclusive
to this worker until close; callers do not concurrently call its direct API.

The constructor allocates an eventfd and a guard-page stack and starts one native
thread. It performs no HIA invocation or filesystem effect. START invokes the
original root HIA without a filesystem effect; STEP applies at most one original
selected effect. ADVANCE copies and delivers an original root removal request.
The higher owner supplies cancellation, active checks and the original deadline;
this worker does not renew or replace them.

Queue returns a positive ticket only after acceptance. One slot remains occupied
through execution and complete reply delivery. The notification syscall happens
after the complete result is published. Its diagnostic cannot convert accepted
work into a refused submission. Poll returns that ticket once, with the original
thread identity and the full original root view. Close rejects both running and
completed-but-unreceived work, preventing a join from hiding an orphaned caller.

The stop marker changes the futex word itself before wake. A wake that precedes
the native thread's wait therefore remains visible. Close also requires root
retirement (or an unused all-zero root). Join remains nonblocking until the
kernel clears the original thread ID, then unmaps only its original guarded
stack and closes only its original eventfd. A failed cleanup retains its actual
state instead of resetting it to a fresh allocation.

The runtime shared object contains only native assembly and HIA. It has no libc
imports, TLS-dependent operations, mutable process-global state, C implementation
or dynamic code relocations. The callback is an internal trusted native observer
and must not require libc/TLS. Production passes no observer; qualification uses
a separate raw-syscall observer in its private executable.

Qualification preserves the complete original root source and all original
domains and limits. Its added worker domain checks 32 concurrent owned roots,
16 socket entries, actual accepted and delivered tickets, 64 immediate close/join
cycles, and full per-call HIA and per-ticket observations. The private C driver
creates fixture inputs and reads results; all owned root effects run on native
worker threads. Native root policy replay and worker delivery mutations are
separate from physical syscall execution.

This component is not connected to the public hub or the full asynchronous
master pipeline yet. These remain explicit false fields in its reports. Original
root error cases that retain custody must remain retained; successful join is
not permission to delete an unrecognized path or discard the original record.

The creating caller blocks signals before clone and restores its exact original
mask immediately afterward. The child reads and checks its inherited mask before
changing it or invoking HIA. A failed caller-mask restoration stays in the owned
context and can be reconciled only by its original creating thread. Qualification
checks the real caller mask before and after all 96 constructors and checks the
actual pre-modification inherited mask of every native thread.
