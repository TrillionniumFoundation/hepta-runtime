# SSH agent snapshot native capability

This private Linux x86-64 component implements the complete agent lookup in
`src/mcp/runtime/ssh_observation_profile.rs`. Its HIA owner controls pathname
admission, socket and peer checks, partial protocol I/O, identities parsing,
SHA-256, the second socket stamp, and the distinct lookup deadline error. The
freestanding carrier performs only the closed HIA actions and owns one socket.

## Authority and scope

The reference build retains the complete original Profile file, validation and
activity modules. The lookup function and its helpers are unchanged; the appended
Rust driver transports requests and exposes results and test-only pending Drop.
Rust 1.95.0 commit `59807616e1fa2540724bfbac14d7976d7e4a3860`, the actual
runtime Cargo lock, features, resolved package sources, complete standard library,
binary, compiler arguments and derived crate are captured and reread. The author
also pins all 17 relevant std, Mio and Tokio source files.

This is a private agent lookup capability. It does not create a Profile, select
an environment socket, start a pool, issue an OwnerTicket, freeze an Activity,
schedule a queue or grant a public route. The outer owner must supply the agent
path from its admitted Profile and the original absolute deadline. Dropping this
lookup closes the retained socket; it has no pool freeze side effect. The outer
owner must preserve its separate request-local treatment of the typed
AgentLookupDeadline error.

All production image addresses, the shared statx anchor and request pointers are
private capabilities. Public JSON cannot manufacture them. Every call on one
request is serialized; free requires no concurrent poll or result borrower.
The output borrow ends at free.

## Six images and native ABI

The image table contains six pointers in this exact order:

| Index | Image |
| --- | --- |
| 0 | agent |
| 1 | directory |
| 2 | policy |
| 3 | sha_stream |
| 4 | error_text |
| 5 | metadata |

The caller lends the unique initialized process statx anchor. This component
never creates or resets a separate availability cell. The directory action uses
the existing forwarded-agent socket mode 2; the policy action uses the original
agent identities operation 4.

`runtime_pool_agent_snapshot_new_native(images, anchor, wire, bytes, &request)`
copies the complete request and makes it read-only. Zero grants the private
request; a rejection leaves the output request null.
`runtime_pool_agent_snapshot_poll_native(request)` returns WAIT
`0xffffffdf`, a complete result extent from 192 through 4288, or INVALID
`0xffffffff`. Every image return and every native return is checked as a full
u64. A completed request replays the same immutable result without effects.

`runtime_pool_agent_snapshot_result_native(request, &wire, &bytes)` returns the
complete extent and a synchronous immutable borrow. Before completion or after
rejection it returns INVALID and clears both outputs.
`runtime_pool_agent_snapshot_free_native(request)` releases the request maps
and any owned socket. FD 0 is valid. Ownership is cleared before close, and
terminal delivery requires that the socket has already been retired.

### Request: HPOASQ01

The header is 64 bytes followed immediately by the full path bytes.

| Offset | u64 field |
| --- | --- |
| 0 | HPOASQ01 |
| 8 | Absolute CLOCK_MONOTONIC nanoseconds, low word |
| 16 | Absolute deadline, high word |
| 24 | Path byte length, at most 4096 |
| 32, 40, 48, 56 | Zero |

The admitted caller supplies the deadline corresponding to its original
Instant. This API does not create a new relative timeout on resume. The original
absolute-path and socket-stamp checks run before entering the lookup timeout.
The Unix socket path bound is applied in the same place after that first stamp.

### Reply: HPOASR01

The header is 192 bytes, followed by exactly the diagnostic length.

| Offset | Field |
| --- | --- |
| 0 | HPOASR01 |
| 8 | Kind: 0 success, 1 ordinary authority error, 2 AgentLookupDeadline |
| 16 | Original errno, or zero |
| 24 | Diagnostic byte length |
| 32 | PID as sign-extended i32 |
| 40, 48 | UID and GID as u32 values |
| 56 | Zero |
| 64 | Original 80-byte Stamp |
| 144 | SHA-256 of the complete identities response body, 32 bytes |
| 176, 184 | Zero |

The Stamp contains ten u64 words: dev, ino, uid, mode, nlink, len, mtime seconds,
mtime nanoseconds, ctime seconds and ctime nanoseconds. Signed timestamp words
retain the original two's-complement cast. UID and mode are checked for u32
width. Success has no errno or diagnostic. Errors zero the entire identity
region from offset 32 through 191.

Only the lookup timer emits kind 2. Its complete error chain is
`observation SSH agent deadline: deadline has elapsed`; its Display is
`observation SSH agent deadline`. A raw I/O timeout remains an ordinary
kind 1 errno 110 error. The outer owner must retain this distinction.

## State and memory discipline

The HIA workspace is 196608 bytes. Request copy, action and acknowledgement
shadow, directory child frames, peer credentials, length and identities body,
SHA stream workspace, policy frame and diagnostic regions are disjoint.
The action at offset 256 is a complete 128-byte frame. Sequence, immutable
arguments, full return and used extent are checked on every acknowledgement.

The carrier uses guarded anonymous mappings for its owner, copied request,
workspace and result. The request and completed result are made read-only.
The final ELF has one allocated .text section, no INTERP or dynamic dependencies,
no TLS, no writable static state and no unresolved relocations. Compiler-generated
AT&T assembly is kept byte-for-byte; a combined Intel-syntax assembler input must
explicitly switch syntax around this translation unit without changing it.

The original inner operation is polled before its timer. The carrier performs
nonblocking socket operations and returns WAIT only when readiness or the
original cooperative budget is incomplete and the same deadline check permits
waiting. A completed post-stamp result is delivered even if that synchronous
stamp crossed the deadline. There is no inserted await between successful
protocol parsing and the second stamp. The implementation does not claim an
identical internal Tokio reactor scheduling trace; the actual original and new
observable lookup results and retained-resource behavior are compared.

## Executed qualification

The final qualification is `qualified-v4/RESULT.json`, 3721557 bytes,
SHA-256 `8d1267946764e9b0c8fd1648b8143ec04283e838d5c006e8ca19c76d562247eb`.
The authoritative job is `1a249a73f88-e37d-12bc7`: succeeded, exit 0, durable
complete output, 10.493946078997396 seconds. The final gate reread 7329 inputs.

The gate retains 52 base scenarios and compares both production and observed
carriers against the complete original Rust function: 104 comparisons. It adds
37 cases: six physical socket/parent/error-order cases, five pending-Drop and
pre-poll lifetime cases, twenty explicitly interposed original syscall cases,
one real FD 0 case across all three domains, and five malformed acknowledgement
cases. Twenty result-frame controls include fifteen rejections and five valid
signed-PID boundary controls.

All 89 case records were fully exported and independently parsed. There are
138 strict JSON-type comparisons: 59 production, 59 observed and 20 explicit
syscall-fault comparisons. The complete behavior export is 695210 bytes,
SHA-256 `0b07a46481d5bb0ebf0067e95f80eb99f653bde1bfbc74bd20a91fe9d5d894f1`.

The real cases include the 65536-byte response bound, 64 identities, fragmented
reads, malformed counts and lengths, early EOF, forwarded socket permission
modes, peer credentials, socket changes, parent changes, path admission before
an expired deadline, typed lookup expiry and a high deadline word.
The fault domain runs the actual original binary with a test-only LD_PRELOAD
interposer and a separate observed native callback. It covers socket exhaustion,
connect EINTR/EAGAIN/refusal/in-progress, SO_ERROR and peer errors, signed PID,
write EINTR/EPIPE/WriteZero, read EINTR/ETIMEDOUT/EOF, body-read EINTR and stamp
timing. These are declared injected observations, not claimed kernel failures.

The FD 0 case relocates only the test input transport to a descriptor at least
64, then observes the real original and native socket at FD 0. Pending Drop
compares complete process FD inventories before and after. The original 60-second
exchange and 30-second cleanup limits remain unchanged.

The first failed admission attempt compared two actually different loaded
compiler module closures as if their admission JSON had to be byte-identical.
The corrected admission still runs the complete original compiler gate, requires
all other admission fields to be equal, and independently validates every source
in both actual loaded closures against the same complete admitted compiler tree.
Actual image build dependencies remain bound to their producer admission.
Two subsequent failed test attempts preserve the bytearray ctypes error and
the original/observed fixture-directory name collision. Neither was converted
to a PASS. The final run uses new output and unchanged policy expectations.

## Reproduction inputs

The frozen source bundle contains the exact 14 author/carrier/reference inputs
used by the normal image builder. The two build scripts and the qualifier are
the executed source texts. The extra controls and original interposer stay in
the same test directory. Use distinct new output directories.

Run `build_pool_agent_original.py` with the actual runtime, fixed Rust sysroot,
the directory containing `pool_agent_snapshot_original_bridge.rs`, and the
bound `status_helpers_native_support.py`. Run `build_pool_agent_images.py`
with the frozen bundle, full runtime and 6056 compiler source/cold tuple, support
file and the complete previously qualified Profile original report required by
that builder. That report's exact dependency source paths must remain available;
the gate does not substitute new paths into an old receipt.

Then run `qualify_pool_agent_snapshot.py` with both actual new build roots and
their complete RESULT SHA-256 values, the same full compiler/cold/runtime/support
tuple, and `--extra pool_agent_snapshot_extra_controls.py`. The normal compiler,
loader, Cargo and source admission gates execute with their original limits.

Moving these files into the repository is a source publication operation.
The repository layout itself has not been executed as a new qualification.
Public pool startup, queue/Core integration, whole-product execution and CI are
all outside this component's completed scope.
