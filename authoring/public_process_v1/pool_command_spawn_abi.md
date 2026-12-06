# Private std Command::spawn producer

This component implements the fixed Linux AMD64 std spawn portion of the
original `Core::command` and the successful `StdChild` handoff. The executable
remains `/usr/bin/ssh`. The qualified implementation uses the complete original
804-byte `Core::command` method and Rust 1.95.0 std source as its reference.
The original Rust driver calls `command.as_std_mut().spawn()`; Tokio
`build_child`, the Core registry, and public pool dispatch are separate scopes.

The policy is authored HIA. Its carrier is freestanding C compiled twice to
identical assembly by the actual fixed C compiler, then linked as a single
executable `.text` without libc, TLS, writable static storage, an interpreter,
dynamic dependencies, or relocations. The full compiler and original cold
admission remain part of construction. The assembly is the complete generated
translation unit; consumers using an Intel-syntax prefix must surround it with
the corresponding syntax directives without editing its bytes.

## Input authority and lifetime

`runtime_pool_command_spawn_new_native` takes an admitted policy image, mode,
the original argument vector, and the immutable Profile agent path. Arguments
are encoded as repeated little-endian `u64 length` followed by UTF-8 bytes.
`argc` includes element zero; the original command ignores that element when
forming the child's argument vector. Agent bytes preserve the original Unix
`OsStr`, including non-UTF-8 bytes. Embedded NUL is reported by `run`, at the
original spawn boundary. A caller must obtain these values from the actual
private Profile and command owner; this API is not a public exec interface.

Mode 1 creates piped stdin, stdout, and stderr. Mode 2 uses `/dev/null` for
stdin and stdout and pipes stderr. The constructor captures the actual parent
PID before subsequent admission may suspend. The successful child receives the
original four environment entries: `LANG=C`, `PATH=/usr/bin:/bin`,
`SHELL=/bin/sh`, and `SSH_AUTH_SOCK` with the Profile's exact bytes.

All methods return a full `uint64_t`. Callers must not truncate high bits.
There is one external owner: concurrent run, take, consume, drop, or free is
outside the admitted domain. The owner must stop all use before destruction;
the internal busy flag does not replace an Arc last-reference protocol.

## Operations and ownership

| Operation | Successful return | Effect |
| --- | --- | --- |
| `new_native(..., &command)` | 0 | Allocate the private command and capture the real controller PID. |
| `run_native(command)` | 128 | Finish the original synchronous spawn protocol and retain the complete response. Repeated run before take returns the same result without new effects. |
| `result_native(command, &bytes, &length)` | 128 | Borrow the immutable 128-byte response until take or free. |
| `take_native(command, &transfer)` | 0 | Move successful PID and optional owned pipes into one opaque transfer, exactly once. |
| `free_native(command)` | 0 | Release the command and its remaining resources. A poisoned, unreaped live child retains custody and returns busy. |
| `consume_native(transfer, &handoff)` | 0 | Move the PID and three optional owned pipes to the private UnixChild producer exactly once. |
| `drop_native(transfer)` | 0 | Close any unconsumed pipes and release the transfer allocation. |

Successful consume does **not** free the transfer allocation. The consumer must
call `drop_native` afterward. The transfer has already cleared its pipe ledger,
so that drop does not close the handed-off descriptors. A caller that abandons
an unconsumed transfer gets the original StdChild drop semantics: pipes close,
but no kill, signal, or wait is performed. This is before Tokio's kill-on-drop
and reaper wrapper. The original and native live-drop controls separately wait
in the test fixture after observing the drop; that wait is not part of Drop.

The handoff struct carries PID, signed stdin/stdout/stderr descriptors (`-1`
means absent), `cached_present=0`, `std_pidfd_present=0`, and two reserved zero
words. FD 0 is valid. Internal ledger tokens are descriptor plus one. Numeric
FD observations in a result do not grant authority to create a transfer.

## Complete response and error domains

`HPCSR001` is exactly 128 bytes, sixteen little-endian `u64` values:

| Offset | Field |
| --- | --- |
| 0 | Magic `HPCSR001`. |
| 8 | Outcome: 0 success, 1 NUL, 2 ordinary errno, 3 original panic domain. |
| 16 | Ordinary errno or panic's underlying errno. |
| 24 | Successful PID; zero for a non-success result. |
| 32, 40, 48 | stdin/stdout/stderr FD-plus-one observations; zero for absent. |
| 56, 64 | Cached-status presence and std-pidfd presence, both zero. |
| 72 | Policy sequence. |
| 80 | Panic category: 1 footer, 2 short receive, 3 receive error, 4 wait error. |
| 88 | Actual child-reaped flag. |
| 96–120 | Four reserved zero words. |

The carrier validates the entire response, full return value, lifecycle ledger,
and extent before publishing it. A panic result requires an actual created
child. Category 1 has no errno and has not reaped; category 2 has no errno and
has reaped; category 3 has an errno and has reaped; category 4 has an errno and
has not reaped. These are separate from ordinary I/O errors. The qualification
retains the original complete Rust error and panic diagnostics; the native
ordinary-error and parent-panic text renderers are not qualified by this batch.

The fixed after-fork fatal diagnostic for a failed NOEX write is transported
in full, including its final LF. It uses the original write-all behavior:
retry EINTR, advance by actual partial writes, stop on zero or another error,
then abort. Actual original and native write buffers, requested counts, kernel
returns, and presented faults are retained in each trace; this does not imply
general Rust formatting or arbitrary signal-handler equivalence.

## Original syscall order

The policy preserves stdio preparation, `SOCK_SEQPACKET` error channel, the
single fork, child dup2, SIGPIPE disposition, `PR_SET_PDEATHSIG`, parent PID
check, fixed exec, and ENOEXEC `/bin/sh` fallback. It preserves the original
receive/wait/panic precedence, the 8-byte big-endian errno plus `NOEX` message,
and close-without-EINTR-retry. Workspace growth and pointer materialization
happen before fork. No Python callback, libc allocation, or TLS operation runs
in the production child.

The original `MakePipe` and `Null` cases can allocate low descriptors. The
carrier follows their actual dup2/CLOEXEC behavior; it does not impose a new
high-descriptor duplication rule. Both modes include actual closed-stdin
controls and explicit FD inventories.

## Qualification and preserved failures

The final production source is source-v6; the normal author remains author-v5.
Normal construction uses native-build-v5. Each final gate has its own durable
successful terminal job and unchanged per-process timeout:

| Gate | Complete controls | Exact scope |
| --- | ---: | --- |
| Normal original std comparison | 30 | Real fixed ssh child, environment, both stdio modes, NUL/large arguments, errors, FD 0, single transfer consumption, and terminal descriptor census. |
| Syscall fault comparison | 46 | Original 40 cases plus six fatal-stderr progress/error cases; kernel entry evidence, owned descendants, original full diagnostics, and actual terminal cleanup. |
| Live Drop | 4 | Both modes with and without initial FD 0; real exec-stop until parent fixture wait, all parent pipe ends closed, child still live, no parent signal. |
| Protocol boundaries | 92 | Actual admitted HIA frame/ACK/growth controls and parent-only callbacks that stop before fork, including full-width return and impossible terminal-frame rejection. |

The successful final reports are `qualification-v4`,
`fault-qualification-v3`, `drop-qualification-v2`, and
`protocol-qualification-v2`. The source export contains their complete pins
and original argv. The full evidence archive preserves 16 reports, previous
versions, case outputs, syscall traces, construction commands, and source
relations. Historical qualification-v1's program concatenation failure,
fault-qualification-v1's missing fatal diagnostic, and
protocol-qualification-v1's impossible panic frames remain failures.
Earlier author, invocation, and transport failures retain their separate
durable records; no later success is backdated to them.

Source layout preparation is a separate data-copy operation. It checks every
source hash and terminal metadata and creates independent files. It does not
rerun any construction or behavioral gate. The original successful execution
paths remain in the qualification receipt. This batch does not claim Tokio
Child behavior, a complete scheduler, Core registry/captured behavior, a live
SSH session, public pool routes, whole Runtime, CI, or a default switch.

## Normal reproduction from repository sources

Use the fixed Runtime source, exact admitted 6056 compiler source and cold
receipt, and the fixed Rust 1.95.0 toolchain specified by the export. Select a
new empty working root. The preparation script only recreates the original
flat input groups; all subsequent builders and gates are their frozen files.

```bash
P=authoring/public_process_v1
T=tests/hia_native/public_process_observation
python3.14 -I -B "$R/$T/prepare_pool_command_spawn_sources.py" \
  --runtime "$R" --output "$W/inputs"
python3.14 -I -B "$W/inputs/production/author_pool_command_spawn.py" \
  --runtime "$R" --hepta "$H" --rust-library "$RUST/lib/rustlib/src/rust/library" \
  --output "$W/authored"
python3.14 -I -B "$W/inputs/native-builder/build_pool_command_spawn_native.py" \
  --runtime "$R" --hepta "$H" --cold "$COLD" \
  --rust-library "$RUST/lib/rustlib/src/rust/library" \
  --source "$W/inputs/production" --authored "$W/authored" \
  --support "$W/inputs/support/status_helpers_native_support.py" --output "$W/native"
python3.14 -I -B "$W/inputs/original/build_pool_command_spawn_original.py" \
  --profile-builder "$R/$T/build_pool_profile_capability_original.py" \
  --runtime "$R" --rust-toolchain "$RUST" --source "$W/inputs/original" \
  --support "$W/inputs/support/status_helpers_native_support.py" --output "$W/original"
python3.14 -I -B "$W/inputs/normal/qualify_pool_command_spawn.py" \
  --runtime "$R" --source "$W/inputs/normal" --native-build "$W/native" \
  --original-build "$W/original" --support "$W/inputs/support/status_helpers_native_support.py" \
  --output "$W/normal"
python3.14 -I -B "$W/inputs/faults/qualify_pool_command_spawn_faults.py" \
  --runtime "$R" --source "$W/inputs/faults" --base-source "$W/inputs/normal" \
  --native-build "$W/native" --original-build "$W/original" \
  --support "$W/inputs/support/status_helpers_native_support.py" --output "$W/faults"
python3.14 -I -B "$W/inputs/drop/qualify_pool_command_spawn_faults.py" \
  --runtime "$R" --source "$W/inputs/drop" --base-source "$W/inputs/normal" \
  --native-build "$W/native" --original-build "$W/original" \
  --support "$W/inputs/support/status_helpers_native_support.py" --output "$W/drop"
python3.14 -I -B "$W/inputs/protocol/qualify_pool_command_spawn_protocol.py" \
  --runtime "$R" --driver-source "$W/inputs/normal" --native-build "$W/native" \
  --support "$W/inputs/support/status_helpers_native_support.py" --output "$W/protocol"
```

`R`, `H`, `COLD`, `RUST`, and `W` are caller-selected private paths with the
exact source/tool identities required by the frozen builders. The preparation
receipt is not evidence that these new commands have already executed.
