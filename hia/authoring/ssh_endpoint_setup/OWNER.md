# Native SSH endpoint setup singleflight

The HIA endpoint registry now gates the actual native master composition before
root creation or SSH spawn. The gate is released at authenticated READY; each
already running master keeps its own original child and cleanup ownership.
The actual qualification ran 49 native capsules and 42 real OpenSSH masters.
One case kept 32 READY masters alive simultaneously with no remaining setup
ticket. No passenger was started by this component.

This is a private composition and a reusable HIA registry owner. The production
endpoint registry, passenger capture future and public asynchronous gateway
remain separate integration work. All reports retain
`production_endpoint_registry_integrated=false`,
`complete_master_passenger_composition=false`,
`current_unix_master_transport_qualified=false`, `public_route_qualified=false`
and `production_activated=false`.

## Qualified identities

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| HIA registry source | 98726 | `a39968218d1a6f9c4fb038964a4993a90742279584a3c15217c6cfe3ed91edde` |
| Source composition | 3484 | `8184047f99c4bd23306aac30ac670b5142b9b0e307cd1902111a33e52c798b9c` |
| Registry native image | 120029 | `35df7e3822a71dcc3561a3b7eaa39b8095da896fffe0e631c2f4c13988c39137` |
| Composed static executable | 696472 | `be2c544779de30f14fa2b1902c1571f38cdd513a5b1f6ffe49d0665aac0e9b50` |

The source has 26 functions, 281 blocks and 1909 operations. Imported byte
primitives retain a complete inverse AST proof. The source author is pinned to
the original `ssh_handshake.rs`, `ssh_direct_master.rs` and dependency lockfile.
The existing master, root, mux wire, authenticated control and original-group
native images are reused byte-for-byte from the master composition. Four exact
carrier insertions add registry admission, READY/terminal release and exit
drop. Reversing those insertions reproduces the complete prior carrier.

The executed development compiler is Hepta
`d3e2c90173cf733e42b299d0c4274df4b593a12f`, with B3 generation
`bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`.
The build requires the already integrated compiler-cache gate in
`scripts/hia_native_build.py`: 17094 bytes, SHA256
`c599f44f658c687bf852a783753bb65e3857427696a835cf3ad95a4ae95ecae3`.
These executions are not evidence for another compiler image or a later full
Runtime tuple. Construction uses Python; the emitted static executable does
not use Python or Rust to execute any endpoint or master policy.

## Original semantics retained

Targets are compared as exact UTF-8 bytes. Empty strings and embedded NULs are
valid registry keys, as they are in the original Rust string domain; later SSH
command admission remains independent. Case, aliases and Unicode normalization
are not folded. Different targets can acquire setup concurrently. Requests for
one target wait in original ticket order; a reserved permit also excludes a
later waiter until its fresh post-acquisition check completes.

Admission preserves the source's biased cancellation, stop and timeout order.
Tokio 1.53.3 `timeout_at` polls its future before its timer. Therefore a free
lock can be acquired even when its deadline has just expired, and the original
post-acquisition check rejects it with the combined cancelled/expired message.
A still-pending lock reports the original pre-setup deadline message instead.
The HIA protocol exposes a separate reserved phase so the physical caller
samples a fresh clock and sticky cancellation flags before confirming HELD.
The original deadline is stored once and cannot be replaced by a later poll,
confirm, release or drop.

Each live request owns a registry generation, an owner capability, a monotonically
allocated ticket and its exact next sequence. Foreign generations, owners,
tickets, stale sequences, wrong phases, rewritten deadlines, reversed clocks
and nonzero reserved fields are refused without changing either owned state or
prior output. Cancellation/drop removes only that original record. Last-owner
retirement clears its target bytes; no idle key remains authoritative. Capacity
growth neither consumes a ticket nor mutates the original arena. Record count
is dynamic, subject to byte-span and allocation limits; there is no fixed
request-count semaphore or MaxSessions threshold.

The master acquires this permit before creating its private root. If setup
fails, it retains the permit through the original master retirement and root
cleanup, matching the original guard lifetime. After authenticated READY it
releases the permit while the master remains alive. Passenger execution and
later master retirement do not reacquire or hold an endpoint setup permit.

## Private registry ABI

All words are little-endian u64. The ordinary borrowed input/output/workspace
ABI is unchanged. Output capacity must be at least 256 bytes and initial
workspace capacity at least 64 bytes. Return `0xffffffff` refuses invalid input,
`0xfffffffe` reports insufficient fixed header/output capacity, and
`0xffffffdd` requests allocation growth. Other successful returns are the
complete output extent, including an original diagnostic when present.

The 128 byte request begins with `HSEQ0001`:

| Offset | Field |
| ---: | --- |
| 8 | Operation: 0 join, 1 queued poll, 2 fresh confirm, 3 held release, 4 original drop |
| 16, 24 | Registry generation and original owner capability |
| 32, 40 | Ticket and expected sequence; both zero for join |
| 48, 56 | Actual current monotonic seconds/nanoseconds |
| 64, 72 | Original absolute deadline; only join supplies these words |
| 80 | Sticky caller cancellation/stop bits 0 and 1 |
| 88 | Join target byte length; zero for all later operations |
| 96 through 120 | Reserved zero |
| 128 onward | Join target bytes, with no terminator |

Join requires an unused nonzero owner capability. Later operations contain no
target or replacement deadline and resolve only the original ticket. The arena
stores a 64 byte registry header followed by live records and aligned target
bytes. Record relocation during compaction/growth cannot change ticket identity.
The HIA byte-span ceiling is `0xffffff00`; allocation failure is not permission
to replace or reset a registry.

Output begins with `HSER0001`. Words at 8/16 contain status/reason; 24/32 identify
the registry/owner; 40/48 identify ticket/sequence; 56 is its last phase; 64/72
echo the original deadline; 80/88 echo the actual call clock; 96 is current live
count; 104 carries required workspace bytes for GROW; 112 is the registry
revision; 120 is zero. Statuses are queued 1, reserved 2, HELD 3, removed 4,
refused-before-setup 5 and growth 6. Reasons 1 through 4 append the exact four
original diagnostics recorded in the composition; reason 5 identifies an
unobserved original guard drop.

## Actual physical composition and its limits

`shared_carrier.S` is a private physical allocator/serialization boundary. Its
argument is one inherited anonymous regular-file descriptor with immutable
device/inode identity, owner UID and shrink/seal protections. The bridge marks
it CLOEXEC. It uses a POSIX file lock for one synchronous HIA call, maps the
current arena, reads the real monotonic clock and sticky native signal flags
inside that lock, then invokes the graph. Required growth uses actual
`ftruncate`/`mmap` under the same lock and retries without a new deadline.
The private mapped-file ceiling is `0xfffff000`; the executed cases grew from
64 bytes through 4096 to 8192 bytes. Larger allocation paths were not exercised.

The lock is released before any root operation, SSH operation or wait. Private
capsules poll queued tickets at one millisecond intervals. This scheduling is
not the production async wakeup implementation. POSIX locks here serialize
distinct capsule processes; they are not a thread mutex for a multi-threaded
runtime. The production integration must use its actual serialized registry
owner and original cancellation capabilities. Do not place these synchronous
capsules or their polling loop directly in the public async hub.

SIGUSR1/SIGUSR2 and input EOF supply the private fixture's cancellation/stop
notifications. The HIA request deadline and ticket remain original. Exact HIA
state transitions are emitted as 256 byte frames on private capsule stderr;
unchanged queued polls are omitted. The embedded clocks/revisions were captured
inside the registry lock. A failed physical registry operation leaves unknown
state untouched and fails closed. Forced capsule-process death reconciliation,
production owner shutdown and thread-task unwinding are not qualified by this
private shared-file boundary.

The actual master still creates, authenticates, signals and reaps its own child.
The Python observer creates only disposable SSH/TCP fixtures and invokes the
native capsules. It never creates a substitute SSH master. All private account
configuration changes remain inside the fixture's mount namespace; the outer
account configuration was unchanged and ephemeral private keys were removed.

## Executed evidence

The repository retains 301 evidence files under
`tests/hia_native/ssh_endpoint_setup/evidence/`, including exact requests,
responses, native transition frames, terminal arenas and kernel traces.

| Gate | Actual result |
| --- | --- |
| Registry native controls | 23 groups passed; includes 256 same-target FIFO tickets, exact targets, negative admission inputs, original deadlines and relocated/grown state |
| Master composition | 9 cases passed; 49 native capsules, 42 actual original OpenSSH masters and 7 pre-spawn refusals |
| Same-target setup | First unready connection held one permit; 31 queued callers had no private root and no SSH child |
| READY overlap | 32 separate READY masters alive simultaneously; setup registry live count already zero |
| Original timeout | A queued 180 ms deadline spawned nothing; after the original holder retired, the next original request spawned exactly one master under its own unchanged deadline |
| Independent cancellation | Queued cancel, stop and EOF removed only their original ticket; the other queued sibling completed |
| Distinct targets | One target reached READY while another target's original setup remained stalled |
| Original cleanup | All 42 original masters received negative-PID group signal before their first original wait; confirmed wait preceded private root removal |
| Transition readback | All 9 cases/49 capsule byte records reconstructed; 7 semantic mutations rejected |

The transition mutations cover an unreleased original permit, a target rebound,
a rewritten deadline, a substituted ticket, a simultaneous second reservation,
a weakened 10-master overlap claim and an invented live count. The readback
checks the actual native bytes before reconstructing cross-capsule order by
registry revision. Native clocks and original deadlines are checked separately.

The kernel traces are complete for their declared syscall filter, which includes
actual exec/spawn/group, private-root, socket authentication and reap operations.
They do not include every syscall: read/write bodies are intentionally outside
the declared filter, so OpenSSH credential reads were never captured in these
published traces. No trace projection is labeled an unfiltered execution.

The retained report identities are:

| Evidence | SHA256 |
| --- | --- |
| `ai395-endpoint-build-v1.json` | `68bc573f95893ea6cc61eef77da6c3ccd410517bf0bd881a959bae524142d13a` |
| `ai395-registry-controls-v1.json` | `5e91f23b2f6fbc9a7714753c46b6447960cb9b9ad3b69321f15d02e8c0360fbc` |
| `ai395-master-build-v1.json` | `ba647d37add5be9c9635bc097060cda297944327b24f2ade77e816f6bdba43b9` |
| `ai395-master-relation-v1.json` | `e51800b40fe7264242d039ebde268d3b8884ad461dc1f088003812954f266a53` |
| `ai395-native-v1.json` | `88fff96083fc4bd9d75472ae444f0485817751d9a832c892f5c7e909df7ceb58` |
| `ai395-fixture-v1.json` | `e20e86764ca0ebae27a86843f522033764e42d22ed2c26f0cb71c928184a2ff5` |
| `ai395-transitions-v1.json` | `64ef767955172b7f37e2ae7a3810c844eef9c8f91ca3175b1a047b96faa5f744` |

Reproduction uses `author.py`, `build.py`, `qualify_registry.py`,
`build_master.py`, `qualify_master.py` and `qualify_transitions.py` in that order,
with explicit runtime/compiler/bootstrap/build/output paths. Every output
directory must be new. The master constructor also requires the complete prior
qualified master build, not an arbitrary executable or a substituted child image.
