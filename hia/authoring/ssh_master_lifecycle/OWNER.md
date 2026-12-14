# Native composed SSH master owner

This component now executes the master side of the current Unix SSH contract
as HIA. It composes the existing root, exact mux command, authenticated control
and original group owners with a new HIA parent. The native qualification
executable creates and reaps its own actual OpenSSH master. The Python observer
does not create a substitute master or implement a lifecycle decision.

This is a private master component, not the complete current Unix transport.
Endpoint setup singleflight, the passenger capture future, the production
child registry and public async gateway integration remain separate work.
All reports preserve `current_unix_master_transport_qualified=false`,
`public_route_qualified=false` and `production_activated=false`.

## Qualified identities

The graph was authored from the pinned source support and imported byte
primitives recorded in `native/ssh_master_owner_composition.json`. The original
Rust contract files are comparison inputs with exact hashes in that record;
they are not dependencies of the executable.

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| `ssh_master_owner.hepta` | 141751 | `45b8078f151cb007354f5a8fc9f9fbb472196d93059cdfa61eb2aa4f3a4b713c` |
| Owner composition record | 6136 | `a0474819838fe61956d0e68d984921a340297c499abd0892f5d826de2aca76e6` |
| Native owner image | 214123 | `03fc037977356740b127e489c7a4f04967b8869300f33377f77857d7a46c2688` |
| Static composed executable | 575664 | `94f5a2f3556d5b9880d9da491b03d2a57295d8a41cbfec3c68d1d891ac68aa6f` |

The owner contains 34 functions, 580 blocks and 2352 operations. It stays within
the original compiler budgets. The build uses Hepta commit
`d3e2c90173cf733e42b299d0c4274df4b593a12f`, whose B3 generation is
`bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`.
The other four compiled images remain exactly the previously qualified root
`465def4a…`, wire `19957c89…`, control `8dcc0394…` and group `a6d07c86…` images.
Their full identities and manifests are in `ai395-build-v2.json`.

The build also requires the already integrated compiler-cache gate in
`scripts/hia_native_build.py`: 17094 bytes, SHA256
`c599f44f658c687bf852a783753bb65e3857427696a835cf3ad95a4ae95ecae3`.
That exact patched builder was used on the execution host. Integration must
retain it when applying this component to a checkout with an older builder.

The construction scripts author/compile/assemble artifacts. The static
executable does not import Python, Rust, the construction scripts or a host
semantic fallback. Its physical execution boundary uses the already installed
`/usr/bin/ssh`; general executable-path resolution is not claimed here.

## Ownership and order

The HIA parent retains the original generation, context, enclosing owner,
root capability, uid and absolute deadline. Native spawn returns a newly
created child capability. The caller never supplies a PID to initialize or
advance this owner. Later retirement requests cannot substitute a PID, root,
child capability or new deadline.

The spawn boundary creates only the requested stderr pipe plus an exec
acknowledgement pipe. In its actual forked child it installs the parent-death
signal, checks its original parent, executes `setpgid(0,0)`, confirms
`getpgrp()==getpid()`, redirects stdin/stdout to `/dev/null` and stderr to the
original pipe, restores the inherited signal mask and executes OpenSSH. Its
first acknowledgement word is the actual confirmed process group. Subsequent
exec-pipe EOF is the spawn acknowledgement; the original child remains owned
and its liveness is checked independently, including early process exit. A
pre-exec errno is waited on before a no-child failure is returned. An uncertain receipt retains the actual child;
an unconfirmed group is never promoted into permission to signal a group.

During readiness, the HIA parent drains diagnostics between control effects.
Cancellation and stop are sticky. The selection order is cancellation, stop,
completed diagnostic drain, then the original deadline/control result. A
performed physical effect is always delivered to the control child before
the parent can select another outcome. Abandonment uses `HSMCD001` for the
child's exact new, unperformed pending sequence. Thus a just-created socket
is adopted and closed by its original control owner.

Diagnostics are counted and discarded by HIA, with the original 8 MiB bound.
Exactly 8 MiB is admitted; the next byte ends the drain. After READY, a private
tick can observe diagnostic completion/error and request cancellation of the
passenger. It does not retire the master or discard an active passenger
future. The enclosing owner must continue polling that original future and
only then request master retirement.

Retirement calls the original group owner with the exact native child
capability and original PID. The original negative-PID group signal precedes
the first wait, including when the leader has already exited but has not been
reaped. Failed/uncertain original wait retains the master object, pidfd and
private directory; it cannot release the registry entry or remove the root.
Confirmed original wait enables exact registry release, then diagnostic drain
under one new 3 second cleanup deadline, then root removal. Release and drain
errors are preserved without skipping removal of a confirmed inactive root.
Root removal still verifies the original identity and never recursively
deletes unknown contents.

## Private parent ABI

All integers are little-endian u64. This is a private capability protocol,
not a public MCP request format. The `.hepta` graph exports the unchanged
borrowed input/output/workspace ABI. It returns `0xffffffdf` for a pending
effect, `0xffffffff` for invalid input and `0xfffffffe` for insufficient
capacity. Completed output returns its complete byte extent.

An initial request is `HSMOQ001`, a 128 byte header followed by temp-directory,
target and encoded environment bytes in that order. Its words are:

| Offset | Meaning |
| ---: | --- |
| 8 | Operation 0: initialize |
| 16, 24, 32, 40 | Original generation, context, enclosing owner, root capability |
| 48 | Original uid |
| 56, 64 | Absolute original deadline seconds/nanoseconds |
| 72, 80 | Actual monotonic seconds/nanoseconds |
| 88, 96, 104, 112 | Temp length, target length, encoded environment bytes, environment count |
| 120 | Reserved zero |

The environment uses the existing exact mux-wire encoding: each item is an
8 byte length, that many non-NUL bytes, then one NUL. Initial buffers require
output capacity `16384 + payload_bytes` and workspace capacity
`65536 + 2 * payload_bytes`. The private static capsule supports initial
payloads up to 65536 bytes. It does not silently truncate larger requests.

An advance request has the same 128 byte header and identity. Operation 1
retires, operation 2 ticks an active master. Words 56/64 and 88 through 112
must be zero. Words 72/80 carry actual current time, and word 120 carries
cancel/stop bits 0/1. It is accepted only from the active phase. The original
deadline remains unchanged, and neither cancellation bit can be cleared.

An effect is `HSMOE001`: operation at 8, original pending sequence at 16,
payload length at 24, arguments at 32/40, generation at 48, zero at 56, then
payload at 64. Parent state chooses the operation; the physical bridge does
not choose a replacement lifecycle policy.

| Operation | Boundary | Actual receipt |
| ---: | --- | --- |
| 1 | Original root HIA owner, prepare/remove | Complete `HSMRR001` bytes |
| 2 | Exact master mux wire HIA owner | Complete `HSMXR001` or its refusal code |
| 3 | Native master spawn from the HIA `HSDCMD01` frame | `HSMPS001`, actual PID/child capability/stderr/pidfd/confirmed group |
| 4 | One control-child HIA invocation | 256 byte pending effect or 128 byte `HSMCR001` result |
| 5 | Nonblocking read of original diagnostic descriptor | Actual byte count/errno and exact bytes, at most 8192 |
| 6 | The exact pending control-child physical effect | Actual `HSMCA001`, including time and original pidfd liveness |
| 7 | Original group HIA owner | Complete `HSGCR001` |
| 9 | Release exact native child registry object | Actual release return; original wait must already be confirmed |
| 10 | Bounded diagnostic wait | Actual nanosleep return, at most 10 ms and never beyond the remaining drain budget |
| 11 | Close exact original diagnostic/pidfd descriptor | Actual close return; the descriptor is not closed twice |

An outer acknowledgement is `HSMOA001`, then generation/sequence/operation at
8/16/24, actual return at 32, payload length at 40, actual time at 48/56,
sticky cancel/stop bits at 64 and zeros at 72 through 120. Payload begins at
128. The parent checks both this envelope and the bound child identity before
changing its clock, flags or owned state. The capsule accepts only parent
requests on stdin; syscall acknowledgements come from its native boundaries.

The output `HSMOR001` has a 256 byte header followed by the original root and
socket paths. Stage at 8 is 0 for READY, 1 for an active tick and 2 for retired
or retained failure. Relevant output fields are:

| Offset | Meaning |
| ---: | --- |
| 16 | Whether a primary or cleanup error is present |
| 24 through 64 | Generation, context, enclosing owner, root capability, actual child capability, original PID |
| 72, 80, 88 | Original reap confirmed, registry release confirmed, root ownership |
| 96, 104 | Primary reason/errno |
| 112 | Independent cleanup bits: group 1, release 2, diagnostic 4, root 8 |
| 120, 128, 136 | Group reason/errno, registry release errno |
| 144, 152, 160 | Diagnostic state/errno/observed bytes |
| 168, 176 | Root cleanup reason/errno |
| 184 | Request to cancel the still-owned passenger |
| 192, 200, 208, 216 | Original root device/inode, root/socket byte lengths |
| 224, 232, 240 | Current original stderr/pidfd, last parent sequence |
| 248 | Reserved zero |

Primary reasons are deadline 1, root 2, wire 3, spawn 4, cancellation 5, stop
6, diagnostic ended before readiness 7, diagnostic failure 8 and control 9.
Diagnostic states are running 0, EOF 1, OS error 2, bound exceeded 3 and drain
deadline 4. The root child's ownership values remain none 0, unconfirmed
created root 1, identity-bound root 2 and removed 3.

## Actual execution evidence

`tests/hia_native/ssh_master_owner/evidence/` contains the exact final build,
physical-child derivation, native execution and observer records. Evidence is
attached to the explicit image/source tuple above, not relabelled as another
Git head or compiler generation.

The final actual qualification executed 12 independent native capsules:

| Control | Observed native outcome |
| --- | --- |
| Authenticated READY and explicit retirement | Original peer authenticated; original group reaped and root removed |
| Authenticated READY and stdin EOF | EOF becomes an original retirement request, with the same cleanup chain |
| Leader already exited, not reaped | Original group signal still precedes first original wait |
| Unknown private-root entry | Original group reaped; nonempty root retained with cleanup error |
| Original root mode changed | Original group reaped; root identity refusal preserved |
| Cancel before readiness | Original master reclaimed; no passenger submitted |
| Stop before readiness | Original master reclaimed; no passenger submitted |
| Original deadline | Original budget expires without reconnect or replacement master |
| Diagnostic EOF before readiness | Actual diagnostic bytes read; original master reclaimed |
| Diagnostic exceeds 8 MiB | HIA bound rejects the stream; original group and root reclaimed |
| Deadline plus root removal error | Both the primary timeout and independent cleanup failure survive |
| Diagnostic descriptor held outside original group by an explicit fixture | Actual 3 second drain timeout; confirmed inactive root still removed |

For the last case, the test deliberately makes a separately identified fixture
descendant leave the original group while holding stderr. Its exact PID/start
identity is recorded and fixture recovery happens after the native terminal
result. That recovery is not counted as a native original-group effect.
For the two root identity/content refusals and the combined error case, the
observer's explicit fixture recovery likewise follows the native refusal.
No account SSH configuration or production installation is changed. Disposable
SSH keys are removed after the fixture closes.

The native receipt qualification has 44 controls. It includes malformed
identities, clocks and reserved words; stale/foreign effects; actual native
wire refusal; uncertain unconfirmed group retention; sticky cancellation;
EOF/deadline selection order; exact diagnostic limit; and independent cleanup
errors. Its socket adoption test invokes the actual native control child,
first supplies valid synthetic root/socket stats, then supplies the new
socket receipt, observes that child's retained FD, abandons its unperformed
connect and observes its original close selection before group retirement.
These are explicitly synthetic kernel receipts, not additional physical SSH
executions.

The 12 published traces are exact projections: every original native owner's
line and original master's pre-exec line is retained byte-for-byte. Later
OpenSSH credential-file reads are omitted. Original and projected hashes are
separate in `ai395-trace-v1.json`; the execution report pins the original raw
traces. All 12 projected traces reproduce the original parent syscall proofs.
Six fabricated observation variants are rejected: missing/foreign group
signal, missing confirmed wait, premature root removal, wrong diagnostic
count and a foreign authenticated peer. The artifacts are not presented as
unfiltered traces.

## Reproduction and remaining integration

Run `author_owner.py` with the pinned source-support environment to reproduce
the graph. Run `build_owner.py` with the pinned d3e2 compiler and retained B3
cache. Run `qualify_owner.py`, `qualify_owner_receipts.py` and
`qualify_owner_trace.py` with separate new output directories. The actual SSH
qualification uses the existing private mount-namespace fixture and original
uid; it changes only disposable fixture configuration.

The physical root and group loops in this qualification capsule are
synchronous calls over their HIA-selected effects. A public async owner must
schedule their individual effects through the runtime's original custody
objects, preserve the exact parent continuation and original budgets, and
avoid blocking the global hub. The private SIGUSR1/SIGUSR2 notifications must
be replaced by the original runtime cancellation/stop capabilities. The
private registry object must be joined to the production registry. The
endpoint setup permit must precede master creation and end after authenticated
READY; the original passenger future must remain polled through its cleanup.
No production takeover is established by this component's successful private
qualification.
