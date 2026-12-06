# Native pool OwnedChild methods

This component implements the five complete `OwnedChild` methods from the fixed Rust pool source: `signal`, `wait`, `terminal`, `verify_live`, and `stop`. The HIA continuation chooses the semantic transitions and diagnostics. A freestanding mechanical carrier performs the requested operations and calls a private Child capability. The production assembly is the complete output of the recorded C compiler, reproduced twice with identical bytes.

The qualified boundary is the method wrapper. The underlying production Unix Child, its internal reaper and pipes, the Tokio timer wheel and cooperative scheduler, Core registration and activity ownership, and public pool routes are still separate work. The tests use actual kernel child processes and the complete original Rust methods, while the new wrapper receives an explicitly test-only readiness, FIFO-lock and timer capability. These results do not qualify that capability as the production Tokio implementation.

## Source and construction identity

The reference pool file is 57,578 bytes, SHA256 `6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a`. The complete postspawn module is retained by the Rust reference builder: 3,641 bytes, SHA256 `242fb404e67759ebc8287dcc0f0dd2017a5066d408a6219e345ba4448567dfa5`. Its presence in the reference executable does not qualify a new native Core or postspawn implementation.

The final carrier C is 17,559 bytes, SHA256 `dd5e15b08d60a0f8528536205951283e5af8bdecb25a6f2985269534905e664d`; its header is 6,007 bytes, SHA256 `86fdae7ad427c1410d33e36f302341a648ee80791cfec3becc08b40af7c575f5`. The generated assembly is 37,962 bytes, SHA256 `ded128a162204f2395f6058cc4b498f765c1f05629897935e3d997c2291201b6`. Its AT&T syntax must be preserved when it is incorporated into an Intel-syntax prefix: change syntax outside the complete translation unit, without rewriting the generated instructions.

The normal author produces 92,556 bytes of HIA source, SHA256 `7e49ae77bf8ec3b26e2ae43147aee58a02b2db93e0a704de6429359ae9aa5adb`. The actual methods image is 114,751 bytes, SHA256 `a7aa7fcac477d22959a1083ff8ca49a0e5dbabd76ba6739009c9349a8a933974`. Construction uses the original full `CurrentServiceCompiler` admission with compiler `6056b159a3a9201017976f9f2d6b37910c72ac51`; the loader constants and author/compiler limits are unchanged.

The four-image tuple is ordered as follows:

| Index | Image | Role |
| --- | --- | --- |
| 0 | methods | The complete OwnedChild method continuation |
| 1 | identity | The previously qualified process identity owner |
| 2 | metadata | The shared statx metadata owner |
| 3 | error_text | The original errno diagnostic owner |

The production carrier closure has one nonempty allocated `.text` section of 13,595 bytes, SHA256 `0a4370a5cf7a427d53007097fa3320b7fb396192ec0038932bef8ff1dbae1438`. The ELF has no interpreter, dynamic dependencies, relocations, writable static section, libc dependency or TLS. The test shared libraries are separate artifacts and are not the public execution graph.

## Authority, lifetime and ownership

`runtime_pool_owned_child_new_native(images, anchor, child_capability, &owner)` borrows the actual Child producer, the immutable capability descriptor, the image tuple and the single existing process metadata anchor. None of these is decoded from public JSON. The caller must keep them alive until all method requests and the wrapper have been released.

The capability supplies the actual child ID, its original FIFO mutex, cached status, pipes, internal reaper and scheduler. It contains the following full-width callbacks:

| Callback | Contract |
| --- | --- |
| `lock_poll(context, request_key)` | Zero acquires the actual guard; one means actual Pending, including the original cooperative-lock behavior. |
| `cancel_lock(context, request_key)` | Retires this request's queued waiter or releases its guard. It does not close or signal the Child. |
| `try_wait(context, request_key, out)` | Preserves the original `waitpid(WNOHANG)` and its no-EINTR-retry rule. |
| `poll_wait(context, request_key, out)` | Polls the original Child future/reaper, closes its owned stdin at the original first-poll point, and caches successful status. |
| `start_kill(context, request_key)` | Uses the still-owned actual Child; returns zero or a raw negative Linux errno. |
| `has_budget(context)` | Observes the actual scheduler budget. |
| `timer_new(context, request_key, seconds, nanos)` | Constructs the original duration timeout at the original point, including checked addition and the far-future fallback. |
| `timer_poll(context, request_key, unconstrained)` | Zero means a real pending sleep; one means elapsed. The unconstrained case is only the original before/after-budget condition. |
| `timer_drop(context, request_key)` | Synchronously retires only this request's sleep. |

The wait callbacks fill four little-endian u64 values: kind `0` for live/Pending, `1` for a cached complete status, or `2` for an I/O error; a sign-extended i32 raw `ExitStatus`; a positive errno; and a reserved zero. The carrier checks complete return registers and frames. Protocol and resource failures are not relabeled as an ordinary Rust error or a successful identity observation.

The wrapper's independent signal pidfd is distinct from the producer's internal reaper descriptor. When the original Child ID is unavailable (`pid == 0`), construction skips `pidfd_open`. Otherwise it calls `pidfd_open(pid, 0)` once, without an EINTR retry. A failure is retained as `None`. Descriptor zero is valid. The wrapper must not substitute the producer's different `PIDFD_NONBLOCK` descriptor.

The original 244-byte Core pidfd-construction block, SHA256 `7551dda2773b611b275d87a8a16d56567506f2c3f4833032b02de045f6485cfa`, is executed whole by the final Rust reference. The added unavailable-ID test first reaps an actual Tokio Child, checks that its ID is absent, and then executes that block. The native fixture likewise actually reaps its child before presenting ID zero. The syscall observations require a real positive child-reap result and no independent flags-zero pidfd open in this case. This checks the constructor edge, not complete `Core::spawn` admission.

`bind_native` accepts one immutable result from the actual process identity owner and publishes it once. `approve_native` performs the separate original Release approval store. These private operations are serialized by the registry owner. Registry insertion before a fallible proof or await is a requirement on the future Core integration, not an operation supplied by this component.

## Requests and results

`HPOCQ001` is exactly 64 bytes. All fields are little-endian u64:

| Offset | Field |
| --- | --- |
| 0 | Magic `HPOCQ001` |
| 8 | Operation: 1 signal, 2 wait, 3 terminal, 4 verify_live, 5 stop |
| 16 | Sign-extended i32 signal, used only by signal |
| 24 | Duration seconds, used only by stop |
| 32 | Duration nanoseconds, used only by stop |
| 40, 48, 56 | Reserved zero |

`start_native` creates an unpolled method future. `poll_native` returns WAIT only when the actual Child lock, wait or timer is pending. The same request and its deadline continue on later polls. A complete result is retained for byte-exact repeated delivery.

`HPOCR001` is 96 bytes plus the complete diagnostic bytes:

| Offset | Field |
| --- | --- |
| 0 | Magic `HPOCR001` |
| 8 | Operation |
| 16 | Kind: 0 success, 1 ordinary error |
| 24 | Value kind: 0 unit, 1 raw ExitStatus, 2 bool |
| 32 | Value |
| 40 | Positive errno or zero |
| 48 | Diagnostic length |
| 56 | Final sequence |
| 64, 72, 80, 88 | Reserved zero |

Success value kinds are checked against the operation: wait returns status, terminal returns bool, and the other methods return unit. Errors have a unit value kind and zero value. Logical header size and full result extent remain distinct. The error diagnostic is transported completely; no substring or prefix comparison substitutes for the original result.

`drop_native` retires a live timer before cancelling or releasing the lock. It does not kill the Child, close the borrowed producer, remove a registry entry or release activity leases. `free_request_native` follows that cancellation contract. Wrapper teardown is quiescent: no concurrent new/start/free-request operations, no outstanding method futures, and an actual successful try-wait or wait observation proving reaping. It closes only its independent signal pidfd and identity copy. The outstanding-request count is a BUSY observation; it does not implement Arc's concurrent last-reference protocol.

## Executed qualification

The final normal build and main methods job is `1a24a5da096-e37d-1331e`, the final original Rust build is `1a24a5f0b3e-e37d-1333c`, and the final extra-controls job is `1a24a637bb0-e37d-13390`. All have authoritative succeeded/exit-zero, complete durable output and confirmed terminal publication.

| Gate | Actual result |
| --- | --- |
| Complete original five methods against final HIA/carrier | 19 scenarios, 67 strictly typed result comparisons |
| Raw HIA request/workspace/output controls | 24 |
| Full return and terminal-frame controls | 9 |
| Private native FIFO/timer cancellation controls | 2 |
| Extra original/native process and syscall scenarios | 20 scenarios, 56 strictly typed method comparisons |
| Complete original FIFO and timer Future cancellation | 2 additional lifecycle comparisons |

The extra scenarios retain ordinary behavior, independent pidfd EINTR/ENOSYS/EPERM, ESRCH/EINTR/EACCES signal results, signal-error versus subsequent wait-error priority, try-wait errors without EINTR retry, wait after actual readiness, unapproved start-kill failure, approved and unapproved actual three-second reap expiration, close EINTR presented only after the actual close, descriptor zero, the unavailable-ID constructor edge, and both original cancellation futures. All observed target processes are owned test children with PPid/UID verification. The observers do not modify code or ordinary data memory.

The original three-second budget is unchanged. The fixture that keeps a child alive for the timeout control is explicit: it controls the attempted kill while preserving the original real timeout. The result is not used as evidence that a real successful SIGKILL can fail to terminate a process.

The final main report is 3,854,303 bytes, SHA256 `b4fe814114efc95c89ffff17752e88c6f439b8a5f26c4d1f1618f78c82a85708`, with 7,213 input/artifact/log bindings. The extra report is 4,980,179 bytes, SHA256 `19b4c255637ea31f4815168e69df09f48a2e568df044ad892e59cd3f7eb2d84d`, with 8,320 bindings. The normal build has 272 bindings; the final original Rust build has 6,570. These are each gate's recorded first/terminal physical reads, not a claim that a later local review reopened every remote input.

Both complete reports, all other retained reports and the source/assembly artifacts were subsequently read in full at fixed versions and checked by SHA256. An independent data-only pass compared all 67 + 56 method results recursively with exact Python types, plus both complete cancellation results, and rechecked FD0, reaping, no independent pidfd on zero ID, actual closes and three-second observations. The original failure due to counting the temporary `/proc/self/fd` enumeration FD as live remains FAIL. The next version checks each listed descriptor with `fstat` and discards only an actual EBADF. Unknown launches were resolved by checking job directories, outputs, both systemd unit scopes and readable owned processes before a fresh launch; they are not successful executions.

## Repository layout and replay boundary

`pool_owned_child_source_layout.json` and the unchanged `prepare_pool_startup_sources.py` create independent flat source groups from exact repository bytes. This is a data operation. Its own input/output checks do not qualify relocated component execution or the public pool.

With `R` set to the exact repository checkout and `S` to a new directory, the data preparation is:

```sh
python3 -I -B "$R/tests/hia_native/public_process_observation/prepare_pool_startup_sources.py" \
  --runtime "$R" --layout "$R/tests/hia_native/public_process_observation/pool_owned_child_source_layout.json" \
  --output "$S"
```

The `source` group contains the final native builder, author, policy, carrier, pins and headers. `authored` contains its three unchanged normal author outputs. `identity-source` and `identity-authored` contain the exact retained identity dependency. `original` contains the final Rust wrapper and driver; `original-v1` preserves the earlier complete Rust driver used by the main method gate. `gate` and `controls` contain the exact executed qualifiers and their explicitly test-only helpers. `retained` holds the unchanged Profile Rust builder, custody support, identity qualifier, observer and transport.

Normal native construction accepts `--runtime`, `--hepta`, `--cold`, `--rust-library`, `--cargo-registry`, `--source`, `--support`, `--authored`, `--identity-source`, `--identity-authored`, and a new `--output`. It reads the full compiler admission, reproduces the author and C assembly, and checks the resulting loader/ELF closure. The original Rust wrapper accepts `--profile-builder`, `--runtime`, `--rust-toolchain`, `--source`, `--support`, and a new `--output`, using the full original Cargo feature graph.

The historical qualifiers intentionally pin their complete predecessor reports. The main qualifier requires the original v1 Rust report; the extra qualifier requires the exact final main report. Changing an output location, rebuilding an original report or changing a source universe does not silently satisfy these pins. Replaying in a relocated layout requires a separately recorded admission domain with complete predecessor source/tool/artifact checks, then fresh original gates and budgets. The frozen readers are not edited to accept a different report, and relocated execution is explicitly unqualified by this package.

This matters because some old ROG compiler and preceding component directories disappeared after execution. Their missing physical inputs cannot be skipped or recreated under the old names to claim a new terminal read. Complete reports and source artifacts already captured here remain preserved; any recovery uses a new owned directory and the normal full admission path.

## Remaining integration

Production integration must supply the actual Child producer and its scheduler/reaper/FIFO/timer contracts, retain process registry and activity ownership before fallible admission, implement the original postspawn proof, preserve cleanup error priority, and close the queue/master/public routing paths. No public pool route, whole-runtime campaign, default switch, old-source deletion, Worker campaign or CI result is asserted by this component package.
