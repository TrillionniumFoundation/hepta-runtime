# Active master and original passenger custody

This source adds the HIA parent that retains one authenticated, READY master
while its original isolated passenger is pending. The parent forwards original
master continuations, observes the original passenger's **raw owner result**,
and retires the master only after that owner reports terminal custody. Caller
timeout completion is not evidence that the original passenger has been reaped.

The independent source and evidence depend on passenger commit
`9485c246ee9846943830e0e3480401a33b4936a1`, endpoint commit
`ec30da5f3c12a148907cc72d2c61e63a284c85f8`, and master-owner source from
`09c949b9f56ca3b2190a6ecbf588d6c8ef21a9b2`. They do not change any public
dispatcher, installed service, source-registry declaration, or production
adoption state. The root integration branch records those separately.

## Exact scope

The entry requires the already authenticated READY master receipt and an
already created original passenger handle. It binds the original generation,
context, owner, root capability, child capability, PID, root device/inode,
root/socket bytes, passenger handle/generation and absolute original deadline.
Each continuation also binds sequence, effect, monotonic time and accumulated
cancel/stop flags. Invalid continuations leave every workspace/output byte
unchanged.

The pure HIA parent is asynchronous: it emits one explicit effect and consumes
its original receipt. `capsule.S` is a **private execution boundary** that drives
those effects against the original native actors. Its root/group bridges remain
synchronous and its per-capsule storage is static. It is not a public async-hub
implementation and cannot be inserted into that hub as a shared global owner.

The private capsule additionally runs the original HIA master startup, generates
the passenger command with the original HIA master-wire module, and submits that
command to the independently qualified original passenger actor. The target,
environment, socket and absolute deadline come from the original master
request. Its private input limits are 65,536 command bytes and 1,048,576 stdin
bytes; they are not declarations of a new production API limit.

There is no Rust, Python or libc runtime implementation in the static capsule.
Python creates private SSH fixtures, observes actual effects, authors HIA and
checks captured evidence. The runtime choices come from eleven exact HIA
machine images. Assembly owns syscall resources, byte movement and the native
calling boundary. The complete original passenger assembly is retained without
an additional change; the master source extraction and dispatch rewrites have
a complete inverse.

## Native behavior

* Pending passenger custody remains owned after an outer deadline passes.
  The parent does not manufacture a completed request or retire its master.
* Master diagnostic EOF alone does not cancel the passenger. Diagnostic error
  or overflow cancels the **same** passenger once; the parent continues polling
  that original owner until terminal custody.
* Caller cancel/stop received by this active parent also targets the same
  original handle once. These active receipts do not establish cancellation
  binding before the original request is queued.
* Master retirement retains the original group, original cleanup deadline,
  stderr drain and owned root. A cleanup failure freezes the shared passenger
  owner and preserves the complete primary/cleanup diagnostic record.
* A successful raw capture can contain a nonzero process exit status. For
  example, a mux passenger that loses its master can exit 255; capture preserves
  that status instead of silently converting it into a successful exit or a new
  transport attempt.
* Output views remain borrowed from the original passenger after both owners
  finish. Only an explicit release effect drops that original handle. The
  released receipt clears output pointers and extents.

The actor's accepted request must receive a terminal response even if its owner
has stopped. The original passenger queue/stop/commit/freeze barrier controls
remain in `authoring/ssh_passenger`; this parent never treats owner-thread exit
alone as an adequate passenger result.

## ABI

`HSPMQ001` initialization has a 128-byte header followed by one exact READY
`HSMOR001` record. Header words are operation at 8 (zero), generation at 16,
context at 24, enclosing owner at 32, root capability at 40, UID at 48,
original deadline seconds/nanoseconds at 56/64, observed monotonic time at
72/80, passenger handle/generation at 88/96, master-record length at 104,
cancel/stop flags at 112, and zero at 120. Flags are the low two bits only.

Release uses the same magic, operation 1, exact original identities, zero
deadline and master length, and a fresh monotonic time. It is accepted exactly
once after the complete result has been published.

The workspace is 2,048 bytes and the output capacity is 16,384 bytes.
`0xffffffdf` means an outstanding effect; `0xffffffff` rejects a request;
`0xfffffffe` reports short buffers. The source-composition JSON binds all field
offsets, imported functions and constants.

`HSPME001` is a 64-byte effect header: kind at 8, sequence at 16, payload length
at 24, original arguments at 32/40, generation at 48, and zero at 56.

| Kind | Original effect |
| --- | --- |
| 1 | Poll the original passenger's raw owner result |
| 2 | Call the original HIA master owner with the exact payload |
| 3 | Perform the original master effect and return its original receipt |
| 4 | Cancel the original passenger handle |
| 5 | Yield for the original one-millisecond scheduling interval |
| 6 | Release the original passenger handle after completion |
| 7 | Freeze the original shared owner after master cleanup failure |

`HSPMA001` acknowledgements have a 128-byte header: generation, sequence,
effect, return value, payload length, current seconds/nanoseconds and flags at
8 through 64; words 72 through 120 are zero. Wrapped `HSMOA001` physical
receipts keep their original identities and bytes. Their observed clock must
fall between the parent's preceding and enclosing observations, and their
flags cannot exceed the enclosing actual flags.

`HSPMR001` is 224 bytes followed by the complete final master record. Its
128-byte parent header is followed by the original 96-byte `HSSRES01`
passenger result. Stage 0 retains the output borrow; stage 1 has released it.
The combined failure flag, raw passenger error, master primary/cleanup fields,
cancel-sent flag and original deadline remain separate fields. A failed or
released combined result clears successful output views.

## Exact source and image identities

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `native/ssh_mux_capture_owner.hepta` | 98,008 | `1921918bcc15b19cb6d89c71e3b028dba5f3c05592c528cab6200c5216684b23` |
| Parent machine image | 156,814 | `0e9deed732af5b77d940a26ffa2d71024a836097269c23765aea35166a2b5a50` |
| Complete derived capsule assembly | 127,715 | `614b890cf3af6e714f64f2a6eeedee33821f246afd478349b0884d9f7c9e65ce` |
| Static private executable | 1,322,472 | `8df368f27cf6699ecd4608db2466e9275e326d359f5e3218a25bdb1eea7ce0ef` |

The parent contains 17 functions, 452 blocks and 1,514 operations. Compilation
uses the explicitly pinned d3e2 Hepta profile and fixed B3
`bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`.
The remote builder is the root's cache-gated 17,094-byte
`c599f44f658c687bf852a783753bb65e3857427696a835cf3ad95a4ae95ecae3`
version. It is explicitly recorded in the build; the older builder in this
isolated implementation checkout was not used for these compilations.

The eleven logical images are parent, master, root, master/passenger wire,
control, original group, passenger child, admission, shared owner, capture I/O,
and caller future. The journal distinguishes master-wire and passenger-wire
calls as policies 9 and 12, so twelve policy IDs refer to eleven images.
Every reused image is checked against its own source SHA, manifest SHA and
complete image SHA. Existing qualified bytes are reused, not reported as newly
compiled images. This is a D3 profile, not evidence for the newer D5 compiler.

## Actual qualification

All remote outputs below are under
`/home/qq/hia-host-processes-24a982-20261207` on ai395. Complete retained evidence
is in `tests/hia_native/ssh_mux_capture/evidence`.

| Execution | Immutable job | Observed result |
| --- | --- | --- |
| `mux-active-build-v1` | `1a250f70de2-e37d-189d6` | Parent compiled to the exact image above |
| `mux-active-controls-v1` | `1a250fde309-e37d-18a28` | 15 groups, 197 native calls; synthetic child receipts explicitly declared |
| `mux-capsule-build-v1` | `1a25105198a-e37d-18a9f` | Eleven-image static composition linked |
| `mux-capsule-qualify-v3` | `1a25109c45e-e37d-18afd` | Five real original SSH masters and five original isolated passengers |
| `mux-capsule-read-v1` | `1a2510bed66-e37d-18b1f` | All 9,765 complete native calls replayed exactly; fourteen mutations rejected; zero kernel applications replayed |

The five real executions cover 262,156 bytes of binary stdout, independent
binary stderr and exit 7; cancellation of an active original passenger;
stop of an active original passenger; the unchanged original 1.5-second
deadline; and the original master exiting before its passenger. Each real
trace establishes:

1. Exactly two original OpenSSH executions, both with confirmed original
   `setpgid(0, 0)`, using the same original private control socket.
2. The passenger uses `ControlMaster=no` and
   `ProxyCommand=/usr/bin/false`, with no passenger TCP reconnection.
3. Actual original passenger wait precedes the original master's negative
   PGID SIGKILL, which precedes the original master wait.
4. The original passenger Entry guard is released once, the private root is
   removed by its native owner, and the unique shared-owner join completes.
   Allocated and freed original request counts agree; owner and join TIDs
   are both cleared.

The reader checks complete before/after input, workspace and output bytes for
every actual native call, not selected fields or projected summaries. It also
checks global native sequence coverage, each metadata instance's full serial
sequence, original deadline/handle/generation binding, and the cross-owner
custody sequence from passenger wait/guard release to master group/root
retirement and explicit parent release. Native and physical mutation controls
reject early master retirement, changed original identity/deadline, leaked
released output, legacy pre-signal try-wait, changed cleanup budget, missing
group signal, missing setpgid and removed reconnection refusal.

The 1,451,301,724 bytes of original successful native journals are fully
preserved in lossless gzip, with raw and compressed identities. After their
complete native replay and a separate decompressed hash check, only those
five redundant raw journal files were removed from this task's private remote
directory. The removal receipt names every original path and identity. The
complete selected-syscall traces are also preserved in gzip. This is not a
claim to have captured unselected syscalls.

The private listener, keys and mount namespace follow the already qualified
service-status fixture. Actual account SSH configuration is checked before
and after and remains unchanged; temporary private keys are removed.

### Retained failures

`mux-capsule-smoke-v1` completed its native chain, but the observer incorrectly
expected stderr without the fixture's enabled OpenSSH DEBUG1 line. The next
fixture uses the original private SSH configuration, and checks the complete
unmodified stderr bytes. `mux-capsule-qualify-v2` stopped at an observer check
that incorrectly spelled the existing wire literal as `ProxyCommand=false`;
the source and actual execution use `ProxyCommand=/usr/bin/false`.

Both failed reports and their stderr are retained. No HIA source, image,
physical runtime instruction, receipt check, timeout or cleanup budget changed
between these executions and the successful v3 qualification. The failed
observer runs are not counted as passing qualifications.

## Remaining integration obligations

These facts remain explicit in the machine-readable reports:

* Bind the original caller cancellation object before queue publication and
  preserve its queued/cancelled/committed linearization point. A copied flag
  observed after obtaining a handle cannot close that gap.
* Compose a separate outer caller future with the whole parent's completion,
  keeping the original deadline and CancelOnDrop while independent custody
  continues. The underlying passenger's cached caller future is insufficient
  when master retirement finishes later.
* Replace the private blocking root/group drivers and static storage with
  per-request public async continuations. Preserve all original wait/drain
  deadlines, negative-PGID identity, cancellation and terminal reply duties.
* Attach the qualified endpoint singleflight owner and the public installed
  configuration/call/output path, then execute that complete public path.
* Compile and qualify the full eleven-image composition under a separately
  identified current D5 compiler profile. Do not relabel this D3 evidence.

Accordingly, endpoint/public async integration, original cancellation before
queueing, outer caller-future integration, current Unix master transport
qualification, public route qualification and production activation remain
false. These private controls do not justify removing the existing transport.
