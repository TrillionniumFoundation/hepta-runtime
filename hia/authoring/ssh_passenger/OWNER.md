# Isolated original passenger custody

This profile closes the Linux isolated-group child boundary required by
`Core::capture` and `OwnedChild::stop_and_reap` in
`src/mcp/runtime/ssh_direct.rs`. It retains the original independent owner,
one-shot Entry, exact child registry object, bounded three-pipe I/O, caller
future, cancellation and unique clear-child-tid join. The runtime artifact is
an ordinary native library with five HIA images and the syscall bridge; it
has no libc, Rust or Python runtime dependency.

The complete master/passenger parent, real multiplexed SSH execution and public
async owner integration remain separate obligations. These controls execute
real local children through the passenger actor. They do not qualify the
production public route or activate a service installation.

## Why the child profile changes

The frozen `ssh_original_child` policy first requests `try_wait` and later a
signal to the leader. Current Unix `isolated_group=true` cleanup instead keeps
the original child unreaped while it sends SIGKILL to that child's original
process group, then waits for that exact child under one original three-second
cleanup deadline. Retiring a leader first could relinquish the process identity
needed for a subsequent group signal.

`ssh_passenger_child.hepta` imports all 14 frozen child functions with exact
inverse AST identities. Its new entry intercepts operation 5 only. Before any
effect it validates the original identity, state, sequence, absence of pipe and
wait borrows, and monotonic clock. A confirmed original wait needs no signal;
an uncertain wait forbids another signal. Otherwise its first effect is 3,
the original group signal. There is no initial effect 2 (`try_wait`) reachable
from a new request in this profile.

Operation 5 now receives actual monotonic nanoseconds in request words 64/72.
It creates the first 128-bit `now + 3_000_000_000` deadline exactly once. The
unchanged signal acknowledgment and original wait acknowledgments still require
their exact effect sequence. Signal errno never substitutes for a wait receipt.
A timed-out retained object keeps the same deadline during final drain, and
cannot receive a renewed signal budget. The 512-byte child workspace and
576-byte output retain their original bounds. Word 200 now counts the derived
cleanup attempts; it no longer means an issued legacy `try_wait` effect.

This is a distinct child/image/bridge tuple. An existing live request from the
old profile is not a migration input. The old physical bridge cannot be linked
to the new child image without the corresponding operation-5 derivation.

## Physical custody relation

`derive_actor.py` makes six reversible edits to the original seven bridge
files. Its inverse recovers every original byte, including the admission,
shared registry, caller future and unique join implementation. The four other
freshly compiled images must still equal their original `qualified_image`
identities; the new child has its own explicit build identity.

The fork child performs actual `setpgid(0, 0)` and checks actual `getpgrp()`
against its own PID. It writes an eight-byte high-bit group marker on the
original CLOEXEC spawn acknowledgment pipe. The parent accepts only the marker
for its exact original fork return. The marker cannot alias a small PID with a
positive errno. EOF before confirmation, duplicate markers and malformed
receipts retain uncertain original custody instead of authorizing a signal.

The private owned field `R_PGID=496` records that confirmation. Before the
derived signal bridge performs `kill(-pid, SIGKILL)`, it requires the positive
original `R_PID` and `R_PGID` to match. The HIA owner has already ended all pipe
and wait borrows. It then consumes the real errno, polls the original wait and
keeps the original registry and guard until confirmation. Offset 496 is private
to this distinct library; another profile's use of that offset is not an ABI
permission to combine the two profiles.

The existing same-child `asm/ssh_public_exec_path.S` boundary is retained
byte-for-byte. This change does not replace the separate HIA exec-search
qualification or claim that all existing physical glue is newly rewritten.
Neither JSON nor an external caller supplies a PID or PGID capability.

## Actual qualification

The committed receipts and complete compressed observations are under
`tests/hia_native/ssh_passenger/evidence`. Gzip files decompress to the exact
raw byte identities recorded by their execution report; no native journal
field is projected away. Kernel traces are complete for the declared syscall
filter, rather than unfiltered traces of all syscalls.

| Layer | Actual result |
| --- | --- |
| Source relation | 15 functions, 376 blocks, 1,234 operations; all 14 original functions inverse exact; author regeneration byte exact |
| Native policy controls | 26 groups, 170 native invocations; explicit synthetic kernel receipts |
| Primary physical execution | 9 applications, 43 registered original children, plus one original fork whose exec actually fails with ENOENT |
| Concurrent original custody | 37 actual live isolated groups and their descendants, all frozen, killed by original negative PGID and reaped with original guards retired |
| Complete primary read | 8,677 native calls across all five policies independently executed against their recorded complete before/after bytes; 10 semantic/physical mutations rejected |
| Freeze publication controls | 3 additional actual applications on the identical library/object bytes; one additional registered original child |
| Complete freeze read | All 92 native calls re-read; no kernel application or effect replayed |

The primary applications cover concurrent binary stdin/stdout with independent
stderr and exit status, active cancellation, caller reference loss while the
independent owner continues, observer disabled, the original caller deadline
through child cleanup, 37 simultaneous original groups, Entry refusal before
fork, actual exec ENOENT after group confirmation, and the unchanged 8 MiB
output limit. Every completed capsule has a persisted original join receipt,
zero original owner TID and equal request allocation/free counts. The C
capsules and Python observers are test fixtures; all process, pipe, admission,
cleanup and join effects remain in the native actor.

The three freeze controls use real scheduling barriers in fixture observer or
Entry callbacks, without editing actor instructions or locks:

1. Pause an original submit after HIA admission and before physical queue
   publication. Freeze and fully join the original owner before allowing that
   same submit to resume. The caller still obtains its original terminal
   refusal; its unused Entry is dropped and no process is created.
2. Pause the original owner after dequeue and before commit. Freeze, resume
   that same owner and observe the refused original caller and unused Entry.
3. Pause inside the original Entry after commit. Freeze, resume that same
   committed request and observe exactly its original spawn, negative original
   group signal, wait, guard retirement and unique join.

The queue publication and freeze paths both hold `C_QUEUE_LOCK`: admission of
a queued node and setting `C_FROZEN` cannot be separated by an untracked later
publication. The actual controls above also cover an already-admitted caller
whose submit resumes after the original owner has exited. They do not infer
caller completion merely from an absent owner thread.

## Exact native identities

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA child source | 84,187 | `41753256d3c0cebabff1e4acb7fbed306f03be5085f20f1aa6815fee350a3bac` |
| HIA child image | 130,210 | `2228f2fe0009fad9d72583cbd31ac31ba16b48accf145181488cc0c31107a627` |
| Derived actor source | 85,249 | `c925dc1b0aa38867dd494143d11b9e0d32191c17dee710f561d0a14de02781a4` |
| Native library object | 587,320 | `bfb503d8b2862b6e71a92c5194b2a41d8a5b24acdccde07d6d3c763ca587a884` |
| Inspection ELF | 592,608 | `769b668a53f3108fbbed44defc12571a4c8fea0390d12aba7936b0cce89b5834` |

These are the actual d3 compiler-profile bytes using the fixed `bfd603…` B3.
The remote construction used the integrated `NativeBuild` bytes
`c599f44f658c687bf852a783753bb65e3857427696a835cf3ad95a4ae95ecae3`, including
the independently delivered compiler cache identity check. A different current
compiler profile needs its own new build and actual qualification; these
receipts do not re-label old images as current images.

## Build and follow-on ownership

`author_child.py` derives the HIA source. `build_child.py` compiles both the
new policy and the fixed original control. `qualify_child.py` performs the
explicit synthetic receipt controls. `build_actor.py` produces the separate
library and its private API fixture; `qualify_actor.py` executes actual children
and `read_actor.py` independently reads complete captured native bytes.
`qualify_freeze.py` links a different private observer to the unchanged object;
`read_freeze.py` reads its complete native observations. Every output directory
is fresh and completed applications are not replayed by either reader.

The next HIA parent must keep the master and its diagnostics alive while it
polls the **same** passenger request. Diagnostic failure must cancel that
original request and continue polling through its independent cleanup. The
outer `capture_result` may already report an original deadline while the raw
owner result is pending; this is not permission to drop the request or retire
the master. Only the original cleanup terminal permits the master/root/socket
retirement sequence. That parent and its public asynchronous physical effect
driver are not present in this qualification.
