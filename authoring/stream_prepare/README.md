# Native stream prepare (Linux x86-64)

The original public controller still performs audit admission and owns the
public route. This separately qualified component does not launch, signal or
connect to any application or broker. It never touches the actual socket root.
Its two private operations are **observe a prepare request** and **publish the
request durably**. Neither result proves readiness or permits an automatic
owner launch on retry.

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

## Private ABI

The executable takes no arguments. Write `HIHSPQ01` for observation, or
`HIHSPW01` for explicit publication, then two little-endian u64 values (key
length and PID count), key bytes, and one little-endian u64 per PID. Close stdin.
The physical frame is bounded; malformed framing exits 64 with no reply.

The `HIHSPR01` reply contains four little-endian u64 values (exit, reason,
body length and disposition), followed by canonical JSON of the stable fields
on success. Disposition 0 is a fresh observation, 1 is an existing matching
request, and 2 is a newly durable publication by this call. No success
disposition is a launch lease. Failure bodies are empty; exit 2 is typed:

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

Packaging binds exact source and its links to admitted HIA native images. The
executable has no interpreter; Python authors and tests are build/verification
tools, not production owners. With `umask 077`, run
`python3 tests/hia_native/stream_prepare/qualify.py <executable> <new-evidence-dir>`
and `python3 tests/hia_native/stream_prepare/qualify_publication.py <executable> <new-evidence-dir>`
on a native filesystem. The publication campaign starts and reaps real
contenders, uses actual syscall failures and crashes only its own test workers,
and verifies state with the unchanged original broker reader. It does not
reproduce power loss, publish an actual owner or start systemd.
