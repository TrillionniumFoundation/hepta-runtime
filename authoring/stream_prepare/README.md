# Native stream prepare intent (Linux x86-64)

The original public controller still does audit admission before calling the
stream owner. This component implements replacement identity and existing-request checks
for that owner; the public entry point is not wired to it yet. It does not publish credentials or state, reserve a session, use
systemd, or check readiness. A fresh snapshot is not a lease. The caller must
use an exclusive, durable publication transition before initiating a launch.
A matching prior request is not evidence that any broker is still running.

The native policy accepts a nonempty UTF-8 idempotency key (at most 256 bytes)
and 1–64 unique application PIDs in caller order. It derives the original
session ID and socket root using the original native SHA-256 implementation.
Each named process is checked against real procfs and the effective controller
login; all four process UID values must match the controller's real UID. Start
ticks and parent are sampled around the UID read. Parent links are checked
twice, including unlisted intermediate processes. The named identities and
boot ID are sampled again before the response. This distinguishes a coherent
observation from a guarantee that an application cannot exit immediately after
the observation.

The caller supplies the open account-private controller state directory as fd 3.
Starting from that descriptor, the read-only boundary inspects
`stream_handoffs/<session>/request.json` without following symlinks. A concurrent
change in inode or record metadata is a refusal. The retained HIA JSON value
module checks the four stable fields written by the original broker; timestamp
and unrelated keys do not participate in identity. Missing base/session means a
fresh observation, but an existing session without its record is a conflict.
The bound on an existing request is 256 KiB, the same as the retained stream
status reader. There is no argument accepting an arbitrary filename.

## Private ABI

The executable takes no arguments. Feed exactly `HIHSPQ01`, two little-endian
u64 values (key byte length and PID count), the key bytes, then one little-endian
u64 per PID to stdin, and close stdin. The physical frame is bounded. A valid
response consists of `HIHSPR01`, four little-endian u64 values (exit, reason,
body byte length, and reuse flag), then the body. The success body is compact
canonical JSON of the stable fields; it does not contain a launch timestamp.
Exit 2 is a typed refusal:

| Reason | Meaning |
| --- | --- |
| 1 | Invalid key or PID input |
| 2 | Duplicate PID |
| 3 | Missing, dead or unowned application, or unavailable boot identity |
| 4 | Later PID is not a descendant of the first |
| 5 | Process identity, parent chain or boot identity changed |
| 6 | Unsafe or changed state path or inode |
| 7 | Existing request conflicts, is missing or is malformed |
| 8 | Native observation deadline or internal result failure |

Malformed physical framing exits 64 without a reply. Packaging binds the exact
authored source and its links to admitted native images. The executable has no
interpreter; the Python authors and tests are build/verification tools, not
production stream owners.

Run `tests/hia_native/stream_prepare/qualify.py <executable> <new-evidence-dir>`
with `umask 077`. It starts and reaps a real process tree, compares accepted
identities and a record written by the original broker, observes real syscalls
with strace, and never opens the actual runtime socket path.
