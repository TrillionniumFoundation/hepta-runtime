# Experimental same-boot non-success terminal policy

Copyright 2026 TrillionniumFoundation. SPDX-License-Identifier: Apache-2.0.

This directory authors and probes an explicitly selected HIA policy for failed,
cancelled, and timed-out Worker outcomes. It is an independent prospective
profile. It does not change the existing successful terminal consumer, enable
a route, consume an installed-release lease, remove an image, or reinterpret
an existing job. The generated source is
hia/native/worker_terminal_failure_policy_v1.hepta.

## Source integration and qualification identity

The terminal implementation was integrated from Runtime development frontier
[`c8f874c3ed1f1dbbd9978ce5e3273f8a2ef49443`](https://github.com/TrillionniumFoundation/hepta-runtime/tree/c8f874c3ed1f1dbbd9978ce5e3273f8a2ef49443/hia/authoring/worker_terminal_failure_v1)
onto the current source producer/catalog mainline. The original
`VALIDATION.json`, `LEASE_VALIDATION.json` and `WORKER_CUSTODY_VALIDATION.json`
are preserved byte for byte as historical records. Their `files[].path` entries
refer to the source tree named in each record and the
[preserved frontier evidence directory](https://github.com/TrillionniumFoundation/hepta-runtime/tree/c8f874c3ed1f1dbbd9978ce5e3273f8a2ef49443/hia/authoring/worker_terminal_failure_v1/evidence).
Those historical execution results do not qualify this new integration commit.

The current qualification records the complete stdout and stderr bytes from
its launcher, recovery, repeated readback and original-keeper-loss transports
in separate files with byte counts and SHA-256 digests. Human-readable error
summaries may be bounded, but the original streams remain retained. A present
`worker-release-launch-diagnostic.json` is linked by its original digest; it is
read-only evidence and does not convert failed sealed execution into a pass.

For a CPython constructor failure, `failed_popen` can retain the original
failed child's PID and the constructor's already completed wait result. It
matches the captured implementation code object, exact `Popen` type, terminal
error-pipe frame and original executable, inspecting at most 32 traceback
frames. The observation reads only fixed identity and numeric wait fields; it
performs no process lookup, retry, signal or additional wait. A missing or
changed implementation remains unavailable. The original error and terminal
outcome are preserved if diagnosis itself fails.

This traceback PID has no independently observed birth identity. Its retained wait result
does not establish successful exec, identify the kernel permission decision,
or authorize later control of that numeric PID. Kernel-window attribution
flags remain false; the new constructor observation is retained separately for
comparison with original kernel evidence. Argument lists and environment
values are excluded from the observation.

The optional `child_preexec` observation is separate from that traceback. The
same captured entry prepares one private nonblocking pipe before the existing
deadline check. Its reader is never inherited by the workload. The existing
preexec callback reads only its own fixed kernel metadata and the original
sealed image descriptor: PID, parent PID, start ticks, boot identity, effective
UID/GID, UID/GID maps, namespace identities, LSM context, NoNewPrivs, Seccomp,
inode ownership and mode, seals, descriptor/filesystem flags, and the original
`/proc/self/fd` path's stat, link and execute-access observation.

The child emits at most one complete canonical JSON record, bounded by both
4096 bytes and the pipe's `PC_PIPE_BUF`, using one nonblocking write. This
bound covers the actual pipe payload; the parent diagnostic file also contains
the original traceback and supervisor observations and can be larger. A record
that exceeds the bound is not written. Missing metadata, allocation failures,
write errors, incomplete records and mismatched original bindings leave an
explicit unavailable observation. They do not replace the original exec error
or authorize another attempt. The writer regains CLOEXEC before collection and
closes in the child's `finally`; the parent closes both of its pipe descriptors
after failure observation or ordinary capture cleanup.

The parent accepts a birth observation only when the pipe record matches the
original failed constructor's already-waited child PID, its own prepared parent
PID and boot, the same sealed inode, and the original monotonic observation
interval. A parent record cannot substitute for the failed child. The record
does not grant execution, recovery, signalling, lease release or permission
attribution. A successful path-access check is distinct from a successful exec.

This callback belongs to the fresh single-threaded supervisor. Its capture
reader threads are created only after the sole Popen and child receipt; the
diagnostic adds no thread, import, process wait, retry, signal or timeout. Its
fixed reads use nonblocking descriptors and check the existing deadline. The
child checks that same deadline again after the optional prelude, immediately
before returning to the original exec operation. Expiry refuses the physical
exec; an unavailable diagnostic cannot extend the original execution budget.
Kernel syscall latency is not preempted by those checks, so bounded bytes do
not constitute a separate hard real-time guarantee. The original Worker,
cleanup, stage and outer job budgets remain unchanged. Future changes that
create threads before Popen require a separate review of the callback.

If an original unit exits before its loaded properties can be captured, the
qualification still fails. The failure path independently retains up to seven
original private files, bounded to one MiB each, including the request, entry,
cgroup origin, launch diagnostic, terminal, witness and child record. Every
retained byte stream has a separate filename, byte count and SHA-256 digest.
Missing files, unsafe custody, concurrent change and retention failures remain
explicitly unavailable; malformed JSON retains its exact bytes with a decode
error. These later observations grant neither execution qualification nor
lease authority. A journal observation failure is recorded separately and
does not replace the first qualification error.

For a newly owned case, `observe_kernel_audit.py` retains a private boot and
realtime/monotonic clock anchor before the original START. It records the first
failure clock and, after the original cleanup, queries the system journal for
the same boot and bounded original window. The fixed command selects both
`_TRANSPORT=kernel` and `_TRANSPORT=audit`, uses JSON with `--all` and disables
the pager. It runs under the original qualifier UID: it does not invoke sudo,
change journal access, security policy, audit rules or unit configuration.

The observer retains at most one MiB of stdout and 16 KiB of stderr while
reading, with a three-second child read/cleanup budget and at most 1025 journal
records. The extra record detects the 1024-record evidence limit. An exceeded
byte, record or time bound remains an explicit prefix/partial observation.
Final elapsed time is also checked after EOF and leader reap: completing these
observations outside the original budget cannot be classified as complete.
Process creation and OS/filesystem blocking are not preempted by this
same-thread deadline. It is a read/cleanup budget and recorded observation,
not an independent hard real-time guarantee; the original outer stage and job
budgets still apply.
Every retained stream has its original bytes, byte count and SHA-256; the
command, exit, EOF observations and observer cleanup outcome are separate.
The observer's unreaped leader reserves its PID/PGID until the owned process
group is stopped, including when that leader exited before children closed
the pipes. Reaping its leader does not claim that escaped descendants cannot
exist. The original 25-minute job, 600-second stage, eight-second Worker
deadline, cases, security settings and execution acceptance are unchanged.

This is receive-window evidence, not causal attribution. The journal's
`__REALTIME_TIMESTAMP` and `__MONOTONIC_TIMESTAMP` describe reception;
`_SOURCE_REALTIME_TIMESTAMP`, when present, records a separately known source
time. None of these timestamps records the failed child's birth identity.
Wall-clock discontinuity, a changed boot,
a window over two minutes or a changed original anchor refuses the query.
The query includes one-second rounding margins and can include unrelated
neighbours. Journal access refusal, rotation, rate limits, dropped audit events,
audit daemon routing and delayed delivery can leave missing evidence even when
the command exits zero with complete output. `audit_history_complete`,
`kernel_events_attributed_to_worker` and `permission_cause_determined` remain
false. The observer PID and retained supervisor PID are not the failed exec
child PID. Attributing a denial would require matching audit event identity and
an independently retained original child/parent and boot/window binding; a
nearby PID or a security profile name is insufficient. Older owners are never
replayed to fill their missing audit window.

The format and selection rules follow the
[systemd 255 journalctl documentation](https://www.freedesktop.org/software/systemd/man/255/journalctl.html)
and [journal field definitions](https://www.freedesktop.org/software/systemd/man/255/systemd.journal-fields.html).
The [Ubuntu audit documentation](https://ubuntu.com/os/docs/latest/how-to/system-management/system-services/auditd/)
describes the separate audit transport and event identity. These references do
not qualify the environment or determine the earlier `EACCES` cause.

The optional selection remains `same-boot-native-terminal-development-v1`.
The existing successful terminal route, current source producer, original
request ownership and complete `FrozenOwner` identity remain in force.
The separate workflow runs all eight original cases with the fixed historical
Hepta compiler identity; the current-source producer uses its separate cold
qualification. Neither route inherits the other's execution evidence.

## Why a new pre-spawn profile is necessary

A real disposable Linux systemd unit was tested with the existing lifecycle
properties, including RemainAfterExit=yes, Restart=no, and
KillMode=control-group. A nonzero supervisor exit retained the failed unit
and its InvocationID but removed its cgroup and cleared ControlGroup. Therefore
a later observer cannot authenticate that original cgroup inode. Merely
accepting a nonzero exit in the existing consumer would remove a required
kernel proof. On the measured Linux 7.0.0-43-generic/systemd 255 host,
even an active/exited successful unit loses its empty cgroup. An original open
directory FD retains the same device/inode and nlink=2; its originally open
cgroup.events and cgroup.procs files return ENODEV. Therefore nlink is diagnostic
only. A missing pathname without prior live descriptor custody still refuses.

The official [cgroup v2 process documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html#processes)
permits removal only without children or live processes and explicitly separates
zombies. This prospective profile requires confirmed reaping of its original
child independently: after the original Popen wait returns, an immediate waitpid
of that original PID must return ECHILD, and the raw errno is checked by native
HIA in both operations. It does not claim all deferred kernel teardown has ended.

The experiment uses two HIA decisions:

1. **Retain the original supervisor unit.** A profile and immutable policy source
   are selected before launch. After the original child is reaped and its
   complete stream bytes and terminal witness are synced, native HIA evaluates
   the complete original binding, exact running-unit identity and non-success
   domain outcome. An independent observer must already hold the live original
   cgroup directory/events/procs descriptors before the workload starts.
   Its only action is permission for this prospective profile's
   supervisor to exit zero, retaining the original unit for later observation.
   The original domain exit code, cancellation, timeout, and child exit code
   remain unchanged in the terminal record. This action grants no lease or
   file deletion permission.
2. **Observe a terminal candidate.** The caller supplies the exact first native
   receipt, the original private records, complete stream hashes, and two fresh
   kernel observations. Native HIA requires the same boot, cgroup namespace,
   physical cgroup inode, unit, InvocationID and supervisor incarnation, the
   original restrictive unit policy, and one of two explicit physical facts in
   both observations: the original current cgroup reports populated=0; or the
   retained original events/procs FDs both return ENODEV, the original directory
   member and original pathname both return ENOENT, and the same retained unit
   has an empty ControlGroup. The latter transports populated as unavailable;
   it never fabricates a populated=0 read. Original descriptor identities are
   checked before and after each observation. Closed or replaced custody fails.
   A native receipt binds the candidate to the original owner, request, lease,
   terminal bytes, origin and policy source. A future authenticated installed
   journal consumer would still need to consume this evidence.

A retained unit with a live descendant is refused. Unknown launch, incomplete
cleanup, incomplete or unsynced logs, inconsistent original child exit, changed
bindings, an unrecognized profile, a missing witness, and a changed first
native receipt are refused. Success is outside this new profile. A cross-boot
observation remains refused. This is not containment of a hostile same-UID
operator. Losing the observer or its descriptors leaves HOLD; reopening a
pathname cannot restore the required original descriptor custody. Observer
restart recovery and all deferred kernel teardown are outside this profile.

## Relationship to existing HIA owners

Hepta's retirement_state.hepta owns in-process native image and path resource
retirement. slot_ledger.hepta owns the SQLite service's slot generations and
execution leases. Neither is the installed Worker release lease protocol.
This component reuses their bounded three-buffer HIA ABI and authoring
machinery, without combining their authority domains or changing their state.

The foreign code here gathers kernel/file/process observations, moves
fixed bytes, executes the native image, and performs the effect returned by
HIA. There is no Python fallback that classifies a terminal candidate or grants
eligibility when the HIA image refuses. Python remains a foreign mechanism
boundary; this development probe does not claim a fully HIA host implementation.

## Closed native byte protocol

Every request is exactly 3,008 bytes. The result is 256 bytes. The workspace
must be 64 bytes and remains unchanged; output bytes after the result remain
unchanged. Invalid ABI extents return 0xfffffffd without output writes.
All integer words are little-endian u64. Signed child/exit codes use their
two's-complement representation and are limited to -64..255.

| Input range | Content |
| --- | --- |
| 0..256 | Version, operation, profile, terminal protocol, original reaping/launch/log facts, original and child exit codes, stream counts, raw ECHILD postcondition, witness protocol, monotonic observation interval |
| 256..704 | Original binding: full private-record digest, owner/request/subject/lease/job/authority identities, nonce, InvocationID, boot, namespace, physical cgroup, supervisor identity, unit/path/description, original request bytes |
| 704..1152 | Complete binding retained in the terminal record |
| 1152..1408 | First actual kernel/unit observation |
| 1408..1664 | Second actual kernel/unit observation |
| 1664..1920 | Terminal hash, witness claim, terminal reread hash, complete witness/request/owner/origin hashes, actual policy source pin |
| 1920..1984 | Pre-spawn requested and captured policy source pins |
| 1984..2048 | Zero reserved bytes |
| 2048..2304 | Exact prior HIA retention receipt; all zero for the first operation |
| 2304..2752 | Complete binding retained in the terminal witness |
| 2752..2880 | Recorded and actually captured stdout/stderr hashes |
| 2880..3008 | Independent original-FD observations: protocol, events/procs errno, directory-relative member errno, original-path errno, and three original descriptor identity checks |

The original, terminal, and witness 448-byte bindings must agree byte for byte.
The kernel blocks are independent observations, rather than a foreign boolean
admission. Their unit, path and description digests are compared against the
original binding. Systemd property strings are transported as closed integer
enums; unknown values remain unknown and native HIA refuses.

Both result authority words are always zero. Action 1 means retain this new
profile's supervisor unit; action 2 means terminal candidate only. Neither is
a direct installed-release lease transition. The full result echoes six
original digests. Refusal has action/outcome zero and no admitted digest body.

| Refusal | Meaning |
| --- | --- |
| 1 | Closed header/profile/protocol/reserved-byte mismatch |
| 2 | Complete original, terminal, or witness binding mismatch |
| 3 | Unknown launch, unconfirmed child reap or missing ECHILD postcondition, cleanup error or unknown effect |
| 4 | Incomplete, unsynced, truncated, changed or mismatched stream bytes |
| 5 | Invalid, inconsistent, ambiguous, or successful domain outcome |
| 6 | Changed boot, namespace, cgroup, invocation or kernel snapshot |
| 7 | Different unit lifecycle or restrictive policy |
| 8 | Cgroup populated state does not match the operation |
| 9 | Original private evidence or policy pin mismatch |
| 10 | Missing or changed prior native retention receipt |
| 11 | Missing, backward, or expired observation interval |
| 12 | Unavailable original descriptor custody or unrecognized physical revocation evidence |

## Reproduction

Use an isolated checkout, an actual Linux x86-64 host with a user systemd
manager, and a source-complete development B1/B2/B3 compiler directory. The
compiler and complete bootstrap receipts are checked before the candidate is
compiled. A development fixed point does not imply cold qualification.

Run these commands with repository root and Hepta/bootstrap paths explicitly:

    python3 -I -B hia/authoring/worker_terminal_failure_v1/author.py \
      --hepta /path/to/Hepta \
      --output hia/native/worker_terminal_failure_policy_v1.hepta

    python3 -I -B hia/authoring/worker_terminal_failure_v1/support.py \
      --runtime /path/to/hepta-runtime --hepta /path/to/Hepta \
      --bootstrap /path/to/bootstrap --output /path/to/fresh-candidate

    python3 -I -B hia/authoring/worker_terminal_failure_v1/qualify_kernel.py \
      --runtime /path/to/hepta-runtime \
      --manifest /path/to/fresh-candidate/native.json \
      --output /path/to/fresh-qualification

The probe creates uniquely named disposable units for failed, cancelled,
timed-out, live-descendant, incomplete-cleanup and deliberately lost original
pin cases. It checks the original
unit identity before stopping only those units, confirms their removal and
retains complete private byte evidence. It also executes native negative
controls against complete bindings, physical kernel identities, unit policies,
stream hashes, reserved bytes, first receipts, ABI bounds and unknown outcomes.

Reports explicitly retain cold_qualified=false, default_route_enabled=false,
installed_release_lease_consumed=false, cross_reboot_qualified=false,
observer_restart_recovery_qualified=false, and
all_kernel_teardown_complete_claimed=false.
A successful component probe alone does not close installed journal
integration, full host rewriting or old-stack removal.

## Prospective journal integration under qualification

The separate lease_consumer.py entry reuses the exact captured original Runtime
directory and source-capture owners. It must be constructed before launch, with
the original lease already bound by the captured installed-release helper. It
then retains the live cgroup descriptors acquired before the business child can
start. It never reacquires missing original descriptors or constructs an
observer from terminal files after the fact.

The terminal HIA image selects an eligible non-success terminal outcome. A
durable complete proof binds that exact native input/result, original
owner/request/origin, selected ledger closure and prepared subject. The separate
installed-release HIA image owns the actual RELEASE transition for that same
lease, request body and job. Pending intent, unknown launch, incomplete cleanup,
changed original bytes, lost custody and different boot/incarnation retain the
original lease. A repeated successful readback must retain the same proof and
unchanged complete state. Neither image authorizes unit cleanup or installation
deletion.

qualify_lease.py exercises newly owned disposable units and journals against
the complete archived prepared subject. Its operator authority and child
programs are qualification fixtures. This prospective entry is not wired into
the production/default Runtime route. It does not qualify observer restart,
cross-boot recovery, installed Worker execution, retirement, cold bootstrap,
removal of the foreign execution/I/O substrate, or whole-stack closure.

The first source publication of this entry is unqualified until a matching
actual integration report is recorded. Earlier terminal-only and journal-only
results do not transfer to this integrated path.

### Recorded finite integration

LEASE_VALIDATION.json now binds the actual complete source trees and receipts
for seven real kernel/journal integration cases: three new local leases released
for failed, cancelled and timed-out original children; four held original leases
for live descendants, incomplete cleanup, a lost original FD and an actual child
stopped after the original journal intent fsync. Three additional changed-byte
controls refused unknown launch, changed original request and changed pinned
configuration. The three positive cases each repeated the same proof/state
readback without repeating the RELEASE transition.

These are 17 actual observer HIA calls plus seven separate supervisor HIA calls.
The complete original reports and durable proof bytes are retained under
evidence/prospective_v1. The prepared-subject fixture is retained in Hepta.
The Python custody, capture, proof and effect-dispatch substrate remains. This
finite result does not activate the default/production Worker route or qualify
observer restart, cross-boot recovery, cold bootstrap, retirement or deletion.

## Original Worker hosted environment comparison

`qualify_ci.py` preserves the original eight ordered Worker cases and requires
actual execution of the sealed fixture ELF in every case. The same original
keeper must release the first three original leases; the five negative cases
must retain their original bound state. Capturing the entry, observing a kernel
refusal, or compiling the two HIA policies cannot satisfy this predicate.

The first Ubuntu 24.04 hosted execution is retained under
`docs/qualification/runtime-integrated-a205/hosted-original-worker/`. It
reached the original supervisor and sealed entry capture but failed with
`EACCES` before the fixture Worker crossed exec. The original lease remained
bound. This failure does not qualify the remaining cases.

The separate `hia-worker-hosted-comparison.yml` workflow selects an official
hosted image explicitly. Its default Ubuntu 22.04 lane is a deprecated-image
capability comparison, not a supported production platform or a replacement
for the original Ubuntu 24.04 result. The available image labels are maintained
in the [official runner-images catalog](https://github.com/actions/runner-images).
Python 3.14 is selected for the fixed Hepta source's Python 3.11-or-later
requirement; all qualification child processes use that same interpreter.
The business ELF still uses the unchanged production sealed-inode exec path.
No manager is created and no host security policy, namespace, unit isolation,
image seal, controller owner, keeper or cgroup constraint is weakened.

`observe_worker_context.py` samples the original supervisor from outside the
unit while the original case runs. Its private origin and request must match
the same job, request digest, subject, nonce, boot, unit, UID and start ticks.
A held pidfd must show that this original process remains alive before and
after bounded reads of its kernel security attributes, status, UID/GID maps,
cgroup membership and namespace identities. Permission errors are recorded.
A missed or expired original process yields `UNAVAILABLE`; no replacement PID
is inspected. The observation has no input to any Worker, lease transition or
qualification success decision. It reports no exec success or release
authority, including when the process context was captured successfully.

The comparison remains a development fixture qualification. It cannot
establish complete HIA business ownership, current cold admission, default
activation, cross-boot recovery or permission to remove the old stack.

### Effective deployment prerequisites

A reachable user manager and an unconfined ordinary command establish only
preflight availability. The selected Worker must be observed under its own
original loaded unit, namespace mappings, LSM context and held sealed inode.
The original START requests `ProtectControlGroups=yes`,
`NoNewPrivileges=yes`, `Delegate=no`, `RemainAfterExit=yes` and `Restart=no`;
it does not explicitly request `PrivateUsers`. The effective user-namespace
setup must be established from the packaged manager and current unit evidence.

`ProtectControlGroups=yes` in `systemctl show` is a requested property, not
proof that the unit has a read-only cgroup mount. The
[systemd 255 execution-environment manual](https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html#ProtectControlGroups=)
documents this option as unsupported in per-user managers. Qualification must
therefore keep the actual cgroup/namespace implementation gap explicit for
that environment; a property string, a surviving directory FD or a same-UID
owner cannot establish containment by itself. A matching namespace identity
also does not prove a private read-only mount was created.

The [upstream AppArmor issue 585](https://gitlab.com/apparmor/apparmor/-/issues/585)
records a relevant compatibility case: systemd-executor creates the user
namespace before the application profile can be selected. An application-only
profile or unit `AppArmorProfile` setting does not by itself resolve that
ordering. This upstream report is deployment context, not evidence about a
particular failed child. A permission cause needs the original child's own
identity plus matching current kernel evidence; an absent audit event remains
absent. The qualifier does not modify LSM policy, namespace settings, mounts,
unit protection, descriptor paths, image permissions or seals. A candidate
environment still owes the original eight actual executions, three original
keeper releases and five retained-lease refusals under the unchanged policy.
