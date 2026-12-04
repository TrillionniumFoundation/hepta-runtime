# Native stream prepare (Linux x86-64)

The original public controller still performs audit admission and owns the
public route. This separately qualified component does not launch, signal or
connect to any application or broker. It never touches the actual socket root.
The original observe and publish operations remain available. An admitted
controller can instead reserve a single launch submission when creating the
request, or inspect a reservation without writing. No result proves readiness.

## Identity and state

The policy preserves a nonempty UTF-8 idempotency key of at most 256 bytes and
1–64 unique application PIDs in caller order. It derives the original session
ID and socket root with the original native SHA-256 implementation. Named
processes are checked against real procfs, including all four UID values, the
boot ID and start ticks. Parent links are sampled twice through unlisted
intermediates. Before publication, the application observation is repeated.
These are coherent observations, not a guarantee that a process cannot exit
immediately afterward.

The caller lends an account-private state directory open for reading as fd 3.
The read-only operation inspects only
`stream_handoffs/<session>/request.json`, without following symlinks. The
retained native JSON module checks the four stable fields written by the
original broker; timestamp and unrelated keys do not participate in identity.
The original reader's 256 KiB extent and 20-second observation budget remain.
An existing session without its request is a conflict; it is never repaired or
replaced here.

## Publication and recovery

The explicit publication operation takes a bounded exclusive nonblocking lock
on its own open `stream_handoffs` directory. It stages the original request,
including the realtime Unix-millisecond creation timestamp, in an exclusive
0700 `.prepare-<random>` directory and a 0600 single-link file. It syncs the
file, reads the exact bytes back, syncs the stage and controller directory, and
checks the live identities and stage name binding again. The commit point is
`renameat2(RENAME_NOREPLACE)` in the pinned parent directory; older writers
that do not take the lock still cannot be overwritten. The call reports a new
publication only after syncing the parent and re-reading the named inode
bindings. The old listing filters out staging names.

Retries that find the same original record sync the existing file and relevant
directories, then confirm the binding again. They report reuse, never another
new publication. Incompatible old records, unready partial old directories and
unsafe metadata are not replaced. A late fault or a lost reply must be
reconciled as an uncertain outcome; there is no launch or automatic rewrite.
An abandoned staging directory is left named and private; automatic deletion
or recovery of such a directory is not part of this component.

## Single launch submission

Reservation is an explicit alternative to plain publication, not a second
step. It writes `native_launch_intent` in the same atomic request, with its
own schema and the deterministic original `hepta-stream-<20 hex>.service`
unit name. The original broker ignores this extra field. The old publisher
and the new reservation compete for the same exclusive final session name.
A request that already exists cannot be upgraded.

Only disposition 3, from a **complete successful response to the controller's
new reservation**, allows that caller to submit the bound unit once. The
controller must already have admitted the state root, executable, launch
environment and manager. It must not retry submission on a lost or partial
reply, a manager error, or missing readiness. A matching durable reservation
on recovery is disposition 4 (outcome unknown), not a reusable permit.
Reconcile the exact unit against the manager, broker identity and the
peer-bound live status or validated final record. An absent observation is
not proof that nothing was started if state custody was lost. This component
returns observations only; it never contacts a manager or acknowledges
an actual launch.

## Private ABI

The executable takes no arguments. Write `HIHSPQ01` for observation, or
`HIHSPW01` for explicit publication, `HIHSPL01` for publication with launch
reservation, or `HIHSPC01` for read-only reservation inspection. Follow with
two little-endian u64 values (key length and PID count), key bytes, and one
little-endian u64 per PID. Close stdin. The physical frame is bounded;
malformed framing exits 64 with no reply.

The `HIHSPR01` reply contains four little-endian u64 values (exit, reason,
body length and disposition), followed by canonical JSON of the stable fields
on success. The JSON body is unchanged in all modes. Dispositions 0 (no
request observed), 1 (matching request), and 2 (new plain publication) do not
authorize launch. Reservation modes add 3 (newly durable reservation, only
returned to its creator) and 4 (matching reservation, submission outcome
unknown). The two original operations still ignore unrelated request keys
and return only 0, 1 or 2. Failure bodies are empty; exit 2 is typed:

| Reason | Meaning |
| --- | --- |
| 1 | Invalid key or PID input |
| 2 | Duplicate PID |
| 3 | Missing, dead or unowned application, or unavailable boot identity |
| 4 | Later PID is not a descendant of the first |
| 5 | Process identity, parent chain or boot identity changed |
| 6 | Unsafe or changed state path or inode |
| 7 | Existing request conflicts, is missing or is malformed |
| 8 | Original observation deadline or internal result failure |
| 9 | Publication failed before committing a request |
| 10 | Durability or the publication outcome could not be confirmed |
| 11 | Existing launch reservation is malformed or names a different unit |

Packaging binds exact source and its links to admitted HIA native images. The
executable has no interpreter; Python authors and tests are build/verification
tools, not production owners. With `umask 077`, run
`qualify.py`, `qualify_publication.py`, and `qualify_launch_intent.py` in
`tests/hia_native/stream_prepare/`, each with the executable and a new
evidence directory on a native filesystem. These campaigns start and reap
actual contenders, exercise syscall and process failures, and inspect state
with the unchanged original broker reader. They do not reproduce power loss,
submit a systemd unit or qualify a running service.
