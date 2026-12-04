# Native host-process capture transport

This private component delivers the fixed Linux process-list ELF through the
existing native bootstrap and captures it through the original native SSH owner.
It assigns no public selector, modifies no shared runtime engine and does not
implement Darwin. Public installation, configuration schema integration and full
service qualification are separate obligations.

## Policy and physical ownership

`wire.pseudo` is compiled into `native/host_processes_wire.hepta`. HIA admits the
complete private request, Linux platform, 20-second timeout, 32-byte helper input,
`u32` pagination cursor and already clamped 1..128 limit. It validates the full
bootstrap header and inherited environment framing, preserves environment bytes,
and constructs the original 12-element SSH argv. The first 10 arguments are copied
from the existing `authoring/public_read/wire.pseudo` literal functions:

```text
ssh -T -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=yes -o ForwardAgent=no TARGET COMMAND
```

The executable name remains `ssh`, resolved by the existing native public PATH
adapter. A NUL inside the configured target produces the existing spawn error
reason 205/errno 22 before submission. No arbitrary executable, command, helper
path or callback is accepted in the private input. A configured target is still
required to come from the installed owner through the separately qualified
configuration projection.

The five original HIA sources are retained byte for byte:
`ssh_original_child`, `ssh_request_admission`, `ssh_shared_owner`,
`ssh_capture_io` and `ssh_capture_future`. They continue to decide admission,
original-child custody, concurrent bounded pipe I/O, original deadline, caller
cancellation, shared registry, owner shutdown and join. The current compiler
build produces source-bound images; it does not substitute an old compiler or
alter the historical CI-only build gate.

The native storage adapter is derived from the complete `asm/public_read_ssh.S`
with an invertible transform. Changes select one build-bound helper, set the
original deadline to 20 seconds, introduce private linkage/magic words and copy a
64-byte capture header. The derivative also closes the predecessor's cleanup
error case: the actor consumes its caller reference even when its final unmap
returns an error, so the adapter clears that handle and marks the request dropped
before propagating the error. The unchanged native capture future is polled; raw owner
results are not exposed. Drop releases exactly the caller's original request
reference. Its independent owner retains any unfinished reap. No caller-selected
PID or alternate wait/signalling path is introduced.

The fixed `public_read_bootstrap.hepta` is reused with its existing explicit stdin
preservation. The SSH input consists of the exact qualified ELF followed by
exactly 32 request bytes, then EOF. The helper executes native HIA and Linux
syscalls. Python authoring/build/qualification files and historical Rust oracles
are not helper or transport runtime dependencies. OpenSSH and the original
shell bootstrap remain external transport requirements.

## Private capture frames

`HPCPQ001` has a 64-byte little-endian header followed by configured target bytes
and one 32-byte `HPNQ0001` helper request.

| Offset | Field | Admission |
| --- | --- | --- |
|0 | `HPCPQ001` | exact magic |
|8 | platform |0 for Linux |
|16 | target length | exact complete target extent |
|24 | stdin length |32 |
|32 | timeout nanoseconds |20000000000 |
|40,48,56 | reserved | all zero |
|64 | target | valid UTF-8; NUL maps to existing spawn error |
|64+target length | helper request | `[HPNQ0001, after_pid:u32, limit:1..128,0]` |

The return is 64 with a separate complete extent. `HPCPR001` has the following
64-byte header, followed by stdout and stderr without alteration:

| Offset | Field |
| --- | --- |
|0 | `HPCPR001` |
|8 | kind:0 captured process output;1 original transport error |
|16 | original reason |
|24 | original errno |
|32 | raw wait status |
|40 | stdout length |
|48 | stderr length |
|56 | zero |

Each stream retains the original 8 MiB maximum. Error results hide partial
stdout/stderr and raw wait status, as the original capture future does. Decoding
remote nonzero exits, UTF-8 lossiness, JSON and pretty rendering belong to the
separate result HIA leaf. The actor's private generation is not copied into the
publicly composable result.

## Callable native interface

The generated ELF exports these private entry points. It does not select an
engine slot or change an existing fixed-child table.

| Function | Arguments | Result |
| --- | --- | --- |
| `host_processes_hub_create` | `envp, actor_ELF, bootstrap_HIA, wire_HIA, helper_bundle` | independent process-lifetime hub or negative errno |
| `host_processes_capture_step` | `context4096, hub, request, extent, mode, descriptor32` | code mirrored in descriptor |
| `host_processes_request_reset` | request context | releases its mappings after output loan ends |
| `host_processes_hub_shutdown` | hub | original shared freeze/join:1pending,0complete, negative error |

`capture_step` modes are 0 (first admission), 2 (resume) and 3 (drop). Resume and drop
must use the identical borrowed request pointer, extent, hub and live context.
The request bytes remain stable until completion/drop. Its 32-byte descriptor is
`[code, owned_output_pointer, output_extent, output_capacity]`:

| Code | Meaning |
| --- | --- |
|64 | completed `HPCPR001`; output loan remains valid until reset |
| `0xffffffdf` | same original caller future is pending; other descriptor words zero |
| `0xfffffff7` | that caller future was dropped; other descriptor words zero |
| `0xffffffff` | private ownership/protocol refusal |
| `0xfffffffc` | physical start/poll resource failure |

The lower-level `host_processes_request_start`, `host_processes_request_poll`
and `host_processes_request_drop` functions remain available for engine bridges.
They preserve the original context layout: hub at 16, request handle 24, absolute
deadline 32/40, borrowed input 48/56, owned output pointer/capacity 224/232 and
complete output extent 448. A context has 4096 zero-initialized bytes. It is
request-owned; the hub and independent actor are shared by the controller.
The physical return from caller release is retained at 464. A failed final unmap
does not leave a caller reference available for a second drop or reset.

## Internal command frame

`HPWCQ001` is an internal 64-byte header:
`[magic,0,capture_request_length,bootstrap_length,environment_length,
environment_count,helper_ELF_length,0]`, followed by the complete capture request,
complete `HSSBR001` bootstrap result and raw environment records. Each environment
record is `[u64 length] + bytes + NUL`. Its lengths cover the input exactly.

The HIA result is 64 with `HPWCR001` header
`[magic,status,command_length,packet_length,0,0,0,0]`, then the complete `HSDCMD01`
command and 32-byte helper request. Status 1 instead carries original reason/errno
at 16/24 and no payload. Output shortage uses the existing `HGRWS002` growth ABI;
the storage adapter grows owned physical mappings and retries the pure HIA leaf.

## Build and qualification custody

`author.py` and `build.py` execute directly pinned Python modules from captured
source bytes, avoiding timestamp-valid stale bytecode for those direct loads.
The build validates the complete original SSH production manifest, reproduces
the storage adapter and its whole predecessor inverse, binds every compiled
manifest to the exact captured HIA source and image, and rechecks inputs before
writing its receipt. The fixed helper is bound to the previously qualified source,
image and complete ELF SHA256.

The native test runner covers the generated SSH argv and raw environment,
request/length/reserved/platform refusals, growth boundaries, binary stdout and
stderr longer than 257 bytes, nonzero wait status, exec ENOENT, target NUL, both
sides of the 8 MiB capture bound, real loopback SSH delivery of the native helper,
20-second timeout, pointer/extent resume refusals, cancellation and original
allocated/freed/spawned/reaped counters. Its process-list comparison uses live
owned witness processes and original samples before/after the remote snapshot;
it compares stable identities and brackets the independently sampled timestamp.

A separate native negative control removes only the new release-error fix. A
qualification-thread seccomp filter fails the completed request's exact final
`munmap` with `EIO`. The predecessor control exposes a second decrement of the
already consumed reference; the candidate refuses that second drop and its reset
does not consume another reference. The negative-control ELF is never embedded in
the transport. The deliberately failed private mapping lasts only until the
qualification process exits.

The loopback test owns an ephemeral sshd, client configuration and temporary keys.
The keys are never included in its receipts. A private forced-command delay
establishes real SSH before cancellation/timeout. The original transport promises
custody of the local SSH child; the test separately cleans its own remote delay
by its frozen birth identity if disconnection leaves it running. This is not a
claim that cancelling arbitrary SSH commands guarantees remote termination.

Qualification receipts are added only after the corresponding native build and
application have completed and their actual output has been read. An uncertain
durable job is observed under its original identity and is never replayed with
a new execution key.

## Qualified result

The actual ROG D6056 build and native qualification have passed. The source-bound
wire image, unchanged original SSH actor, fixed native helper and derived
transport ran together. `qualification/RESULT.json` records these results:

| Control | Observed result |
| --- | --- |
| HIA command framing | 12 valid cases, 7 capacity boundaries, 39 malformed frames |
| Original capture behavior | 6 raw stream/error cases, including both 8 MiB limits |
| Real SSH helper | Original before/after process samples equal the native result; timestamp bracketed; complete ELF plus exactly 32 request bytes delivered |
| Caller drop | Established SSH child released and reaped; repeated drop refused |
| Deadline | Exactly 20000000000 ns configured before preparation; actual completion at 20.000838303 s with original reason 703 |
| Cleanup failure inverse | Kernel `munmap` EIO reproduces the predecessor's reference underflow; candidate clears its handle, refuses a second drop and leaves the reference count at zero |

Each real loopback case ended with one request allocated/freed and one child
spawned/reaped. The fixed helper is 143672 bytes; the observed owned SSH stdin is
143704 bytes. The final wire HIA source is 56893 bytes with SHA256
`cd89294331b3c44a8d69f999e4c4ea95bd411e70068716f329470b343636b49f`.
Its native image is 58337 bytes with SHA256
`e1151e0d89e0debde9132e6598172f0efefe2e042dd5e3ac6e00cf0ed74e5d6d`.
The derived transport ELF is 8992 bytes with SHA256
`2353b3e4b0d98af139ce397344e073b02d1c2e61d3cf426b3935c0154f4ad427`.

`qualification/READBACK.json` binds all 37 exported source, build, manifest,
application and durable job files, plus all 9 current source inputs. Full member
hashes and three original durable exit witnesses were verified after readback.
The compressed complete readback packet is retained beside the individual
records. The earlier outage snapshot lives under `qualification/history/`.

The first build's missing output directory and the first application's SSH
`EPIPE` remain recorded. Independent actual loopback runs with the unchanged
product passed both alone and after the raw capture controls; the original
`EPIPE` cause was not established. The final qualification replaces a fixed
test-server reload delay with bounded authentication through its actual private
forced-command gate, and preserves daemon diagnostics before fixture cleanup.
This changes only fixture readiness. It does not retry product requests or alter
the original capture policy, source, actor or product images.
