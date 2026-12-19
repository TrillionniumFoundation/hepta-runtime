# Mac local view ownership and recovery

Local Mac `view` operations use a bounded readonly helper process so a blocked
file open, directory traversal or ignore-file read can be cancelled and reaped.
The parent retains session rendering, delta state, line identities and hints.
The helper performs the selected filesystem operation and returns a complete
bound reply. Remote SFTP routes continue through their existing transport.

## Startup and admission

The hidden `local-read-worker` command runs before Tokio and receives its
request through descriptor 3. It opens no runtime configuration. The parent
starts it with null standard streams, a private socket, a new process group,
reset signal handling and `POSIX_SPAWN_CLOEXEC_DEFAULT`. Other controller
descriptors are excluded; the original environment remains available to the
directory walker's existing ignore-file behavior.

Configured MCP startup initializes ownership beneath `state_dir` after either
configuration-loading branch. Standalone filesystem use initializes lazily in
the canonical, private per-UID temporary root. Both paths use
`mac-readonly-owners-v1`, descriptor-relative directory traversal and the same
held transaction-lock inode.

Admission is permanently frozen for the process when request-scoped shutdown
begins. This freeze precedes draining the other asynchronous owners. It also
applies while the lazy global manager is still being initialized: completing
that initialization cannot reopen admission or launch a new read request.

## Original helper lifecycle

Before spawning, the custodian durably records an intent containing a random
nonce, the request digest and the controller's process birth identity. The
helper's handshake must match its actual spawned PID, parent, process group,
UID and birth timestamp as well as the nonce and request digest. The original
child record is durable before the parent sends any target path.

The helper supports file bytes, metadata, existence/type checks,
canonicalization and directory listing/content search. Framing limits apply
before allocation; replies bind the full payload length and digest. Extra,
truncated or mismatched frames fail. File reads retain the existing 5 MiB
input bound and the final view retains the 8 MiB result bound.

| Boundary | Behavior |
| --- | --- |
| Each spawned helper operation | Original 30-second deadline |
| Cancellation or operation failure | Identity-bound process-group kill followed by physical wait |
| Physical retirement | Original 2-second reap deadline |
| Complete successful reply | Accepted only after successful child exit and wait |
| Unconfirmed retirement | Retain original intent, write an Unknown record and block new readonly admission |
| Restart reconciliation | Inspect the original birth identity and retained records; never repeat a historical request |

The 30-second clock covers the spawned helper protocol and operation. Durable
intent preparation and ownership reconciliation occur before that clock; a
`view` can also perform several separate helper operations. It is therefore
not a 30-second whole-request guarantee. Transaction-lock acquisition has its
own original 2-second bound.

Dropping a request cancels its token while the separate custodian keeps the
child. A successful kill signal alone does not establish retirement. If wait
cannot be confirmed, the retained record keeps
`request_replay_authorized=false`. Reconciliation releases the block only when
the original process identity is gone or the owning controller reaps it.

## Complete local directory results

Local directory listing and content search propagate errors exposed by the
directory walker and reject metadata, annotation and selected-file read
failures. This applies to Mac and the existing non-Mac blocking collector. An
ignore-rule error can accompany a successful `DirEntry`, so it is checked
before directory entries are filtered from the file result. Fixing the ignore
file permits a fresh ordinary read.

The pinned `ignore` dependency internally suppresses some ignore-file I/O
errors. Those suppressed errors are outside this collector's error guarantee;
the new controls cover invalid ignore rules and errors the walker exposes.
The separate FIFO control exercises cancellation of an actual blocked
ignore-file read. The dependency and Cargo identity remain unchanged.

Glob selection, deterministic result order, binary detection and the existing
large-file handling remain part of the collector. An unreadable selected file
causes an error; excluding that file with the caller's explicit pattern allows
the remaining complete result. A failure does not silently broaden the query.

## Qualification

`local_read_tests.rs` exercises actual fixed-descriptor child reads, cancellation,
blocking FIFO and ignore-file reads, descriptor inheritance, failed physical
retirement and original-record recovery. Its ignored helper entry is invoked
explicitly by those child-process tests. It is not counted as an independently
passed test. The initialization/shutdown control pauses the global manager
before publication, freezes shutdown, releases initialization and checks that
both retained-manager and lazy read paths refuse admission without a new
intent or child.

`local_read_wire_tests.rs` tests actual socket framing. The directory controls
exercise invalid root and child ignore rules, complete recovery after repair,
and unreadable selected files in both listing and content-search modes. The
permission control requires a non-root Unix qualification account with an
effective unreadable-file boundary.

Run the locked Rust checks, Clippy and isolated nextest suite in both feature
configurations. The Mac helper additionally requires native Mac execution;
Linux checks alone do not exercise its process, filesystem or recovery APIs.
Use the release binary's ordinary MCP view path to qualify CLI dispatch,
session rendering and shutdown together before activating an installation.
