# HIA original isolated process group retirement

`native/ssh_original_group.hepta` implements the isolated Unix group branch of
`OwnedChild::stop_and_reap` in `src/mcp/runtime/ssh_direct.rs`. HIA retains the
original child capability and original group number, chooses the group signal,
waits only the original child, and preserves the original three-second cleanup
deadline across every continuation and repeated retirement call.

The current contract checks `reaped` and `wait_failed` before starting cleanup.
For an unreaped isolated child it **signals the original group before consuming
any original wait receipt**. An exited, unreaped group leader still reserves
the original identity while descendants may remain alive. A signal error must
still lead to an original wait; confirmed original reap succeeds even when the
signal returned `ESRCH`. A failed wait retains custody and refuses later signals.

The native HIA owner follows that ordering. It never performs a preliminary
`try_wait`, selects another PID, renews the cleanup deadline, releases a guard
or registry entry, or interprets a signal return as a reap. The boundary calls
nonblocking `wait4` for exactly the original child and reports the actual
status. A bounded timer effect allows other owners to progress between waits.
The timer is capped to the remaining absolute deadline. After a wake, the
original wait is attempted before judging timeout, and an actual reap is
adopted before a simultaneously expired clock can select the error path.

## Trusted ownership boundary

The context and child words are private capabilities provided by the existing
independent owner. HIA binds every result to those original words, generation,
and original PID. This component cannot authenticate arbitrary caller-selected
numbers as kernel ownership. A public JSON PID must never initialize it.
The initializer requires an isolated-group creation receipt supplied by the
trusted native bridge. The future master owner must keep the original registry
object, entry guard and workspace alive until confirmed reap or reconciliation.

`carrier.S` is a static qualification capsule. It accepts one fixture number
from `0` to `5`, creates a fixed native child tree, executes `setpgid(0, 0)` in
the original child, and obtains its actual creation receipt through an owned
pipe. HIA selects every retirement signal, original wait and bounded wait timer.
The capsule independently verifies each selected target against its original
fork-owned child before issuing the syscall. It contains no Python, Rust, C
runtime, shell, arbitrary command, public PID or dynamic executable lookup.

The capsule also acts as a child subreaper so it can collect its explicit
fixture descendants. That fixture role is not a production master registry.
When HIA deliberately retains custody for an already exhausted deadline, the
capsule writes the HIA result first and then performs separately recorded
fixture recovery. Those later recovery calls are excluded from all HIA effect
counts. The prior-wait-failure case explicitly preconsumes the fixture child
and obtains an actual `ECHILD`; it qualifies the uncertain-wait refusal, not a
normal successful original-owner path.

## Private byte ABI

The native entry needs a 160-byte output and 256-byte private workspace.
Ordinary words are unsigned little-endian 64-bit values; negative syscall
returns retain their two's-complement bits. Frames are exactly 128 bytes.

An initialization frame begins with `HSGCQ001`:

| Offset | Value |
| --- | --- |
| 8 | Operation `0` to initialize |
| 16, 24, 32 | Nonzero original generation, registry capability, child capability |
| 40 | Original PID from 1 through `INT32_MAX` |
| 48 | Confirmed isolated-group creation, exactly `1` |
| 56, 64 | Previously confirmed reap and uncertain-wait flags |
| 72 | Whether the original cleanup deadline already exists |
| 80, 88 | Persisted absolute monotonic deadline seconds and nanoseconds |
| 96, 104 | Actual current monotonic seconds and nanoseconds |
| 112 | Prior raw wait status, only with a confirmed prior reap |
| 120 | Reserved zero |

Without a previous deadline, the first actual retirement establishes exactly
`now + 3 seconds`. Already reaped or uncertain-wait states emit no physical
effect and do not manufacture a new deadline. Operation `1` repeats retirement
only after a terminal result, with the same original identity and actual clock.
Its words from 56 through 88 and from 112 through 120 must be zero: a repeat
cannot substitute new state or a later deadline for the retained original.

A pending call returns `0xffffffdf` and an `HSGCE001` effect. Its operation,
unique sequence, first argument and second argument are at offsets 8, 16, 24
and 32; the remaining bytes are zero.

| Operation | Physical syscall selected by HIA |
| --- | --- |
| 1 | `kill(-original_pid, SIGKILL)` |
| 2 | `wait4(original_pid, status, WNOHANG, NULL)` |
| 3 | Monotonic bounded wait, no longer than 10 ms or the remaining deadline |

The receipt begins with `HSGCA001`: original generation at 8, exact pending
sequence and operation at 16 and 24, actual return at 32, raw wait status at 40,
and actual monotonic clock at 48 and 56. Words 64 through 120 are zero. A wait
success must name exactly the original PID and carry an exited/signalled status.
Pending, failed, foreign-PID, stopped-child and malformed receipts cannot release
custody. Wrong generations, sequences, operations and regressing clocks are
rejected before workspace mutation. Invalid receipts leave the original pending
effect and ownership intact; the caller remains responsible for its actual
physical receipt and reconciliation.

Completion returns 160 bytes beginning with `HSGCR001`:

| Offset | Value |
| --- | --- |
| 8 | `0` for confirmed reap; `1` for retained custody |
| 16, 24, 32, 40 | Original generation, registry, child capability and PID |
| 48 | Reason: `0` reaped, `1` prior uncertain wait, `2` deadline exhausted, `3` wait failed, `4` timer boundary failed |
| 56, 64 | Original group signal errno and original wait errno |
| 72, 80 | Confirmed original reap and uncertain-wait flags |
| 88, 96 | Persisted original cleanup deadline |
| 104 | Confirmed original raw wait status |
| 112, 120 | Last effect sequence and deadline-present flag |
| 128, 136 | Last actual monotonic clock |
| 144, 152 | Timer boundary errno and reserved zero |

The caller can release the existing registry and guard only after the confirmed
original reap flag. Error text composition and any later directory-retirement
error remain responsibilities of the complete master owner.

## Native execution evidence

The HIA source contains 13 functions, 171 blocks and 655 operations. It was
compiled with exact Hepta commit
`d3e2c90173cf733e42b299d0c4274df4b593a12f` and independently pinned B3 generation
`bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 40433 | `bccd50475b549c292b3df8b64933c0094a6d727cc3813937b3faa40c1f20809a` |
| Native image | 64167 | `a6d07c86919a814a1eea340f5f376e605e15ff649fb2957c304160cf88d5d48f` |
| Static fixture capsule | 72976 | `89c397424db524660efee2485cd53b016e171730ad1262a50552d1f63d1bbc4e` |

The actual ai395 build is retained in
`/home/qq/hia-host-processes-24a982-20261207/original-group-build-v1`.
The six physical executions are retained in `original-group-smoke-v1`, durable
job `1a2503b4937-e37d-1792a`. Every execution returned zero with empty stderr.
The independent reader reconstructs interrupted/resumed syscalls and confirms
the actual original fork, group creation, group signal ordering, original wait,
and descendant wait. It does not substitute a later bare-PID `/proc` lookup
for identity-bound wait evidence.

| Physical case | HIA result and actual kernel evidence |
| --- | --- |
| Live leader with descendant | One original group signal, original reap, descendant killed by SIGKILL and actually reaped |
| Exited, unreaped leader with live descendant | `waitid(..., WNOWAIT)` observes exit; HIA signals the original group before the first consuming original wait; descendant is terminated and reaped |
| Confirmed prior original reap | No HIA signal or wait |
| Actual prior `ECHILD` fixture | Uncertain wait retained; no HIA signal or wait |
| Original group disappeared | Actual `ESRCH` group signal still leads to a successful original wait |
| Persisted deadline exhausted | Two HIA calls select no signal or wait and retain the same original deadline; later fixture recovery is separately marked |

Another 34 controls execute the same compiled HIA image with explicitly
synthetic receipts. They cover malformed ownership inputs, stale generations
and sequences, substituted effect kinds, impossible syscall returns, clock
regressions, non-reap statuses, replayed completions, signal-error/wait-error
composition, late original wait adoption, persistent timeout and a timer capped
to the final 50 nanoseconds. These controls do not claim actual physical syscall
execution. `qualify.py --captured` reads the retained actual kernel trace without
re-executing the child tree.

Reproduce source authoring with `author.py --runtime ... --hepta ... --output ...`,
then `build.py --runtime ... --compiler ... --bootstrap ... --output ...`.
`qualify.py --runtime ... --build ... --output ...` creates its own fixed child
trees; add `--captured ... --capture-job ...` to inspect preserved executions.

## Integration still required

This closes the isolated-group retirement component under actual Linux kernel
effects. The full current Unix master transport still requires native endpoint
setup serialization, master and passenger registry integration, master-specific
descriptor layout, bounded diagnostic drain, private directory retirement and
public async integration. The existing frozen direct actor, public registry,
production gateway and installed service are unchanged by this component.
`current_unix_master_transport_qualified`, `public_route_qualified`, and
`production_activated` remain false.
