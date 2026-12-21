# Ubuntu 24 system-manager component experiment

This diagnostic tests whether a system manager can establish the required
namespace boundaries and then execute the original sealed-image mechanism as
the original non-root UID/GID on one ephemeral GitHub-hosted Ubuntu 24.04 VM.
It does not change the selected Worker launcher or any original qualification.

## Scope and review boundary

The separate workflow runs only on the dedicated
`diagnostic/hia-system-manager-component-20261221-a79e` branch. Publish that
branch only after reviewing this complete experiment. There is no automatic
main/PR trigger, production deployment, persistent service installation,
privilege broker, AppArmor profile load, or sysctl write. The driver refuses
non-hosted environments and a root caller. It creates one uniquely named transient service. The explicit `--owned-parent`
mode also creates one token-bound parent slice. Cleanup targets only the
original bound invocations; no persistent unit is installed.
The dedicated prefix keeps this component experiment outside the existing
Rust workflow's broad `experiment/**` trigger. No original CI filter changes.

The unchanged production base is Runtime
`20d53862ccc10effe84612f248a9514c752c30e2`. This observation candidate is based
on exact component commit `036a56655ac0e6fe5ea5b5a49701d8c76e024c3b`.
The original 45ff, 9c5, 35b2 and 036a results remain retained.
The original selected Worker sealer and exec diagnostic implementation is
imported after checking its complete SHA-256. The original launcher,
terminal observer and Worker qualification workflow are separately pinned and
checked unchanged before and after the experiment against the exact checkout.
The existing rejection of selected Workers on `system_jobctl` remains intact.

The Ubuntu 24 user-manager refusal is already explained by the original
`systemd-executor` userns transition and actual AppArmor exec denial. This
experiment evaluates an explicit alternative installation architecture. A
positive result cannot convert the old user-manager failure to PASS.

## Concrete component

The normal unprivileged runner invokes `sudo -n systemd-run --system` with
fixed properties. `User` and `Group` are its original numeric UID/GID. The unit
retains `PrivateUsers=yes`, `ProtectControlGroups=yes`, `NoNewPrivileges=yes`,
`Delegate=no`, `KillMode=control-group`, `TimeoutStopSec=10s`,
`RemainAfterExit=yes` and `Restart=no`. This component exercises the network
denied policy with `PrivateNetwork=yes` and the original
`RestrictAddressFamilies=AF_UNIX AF_NETLINK`. All process capability sets are
required to be empty when the supervisor and native fixture run.

Systemd's minimal PrivateUsers mapping includes root and the original primary
UID/GID. Supplementary groups are recorded as the kernel exposes them in that
namespace. This is not qualification of a new production group/owner protocol.

The component's 464-byte fixed x86-64 ELF reports PID, parent PID, UID/EUID,
GID/EGID through actual native syscalls, then waits on a pipe for one ACK byte.
While it is alive, the original supervisor reads `/proc/<pid>/exe`, checks its
actual device/inode, seals, and every executable byte against the original
capture, and observes its real UID, capabilities, LSM label and namespaces.
The native fixture then emits an exact final stdout marker and exits 37. Its
complete stdout and stderr must match exactly, and its original wait must
complete. It creates no descendants, network traffic or filesystem writes.

The supervisor also observes its actual cgroup fd, mount identity, cgroup-v2
filesystem, mount `ro` flag and `ST_RDONLY`, and verifies that opening its
`cgroup.procs` for writing is refused. It never writes a PID to that file.
The child must share the observed mount/user/network/cgroup namespaces and
original cgroup. A loaded `ProtectControlGroups=yes` property cannot replace
these kernel observations. An AF_INET socket creation must be refused.

The supervisor publishes an atomic readiness record, then waits for the outer
observer's exact acknowledgement within its original 8-second deadline, before
launching the sealed native image. While the supervisor is still alive, the
outer observer binds the first manager InvocationID once, checks all loaded
boundary properties, independently reads the actual PID/start time, all four
UID/GID fields and cgroup membership, and opens the original cgroup directory
and `cgroup.events`. Their
device/inode and mount identities are retained until cleanup. A second live
manager/process-identity observation must agree before the acknowledgement is written.
The acknowledgement binds the exact readiness bytes, invocation, PID/start
time and cgroup identity. Every later manager observation must preserve that
invocation; cleanup refuses a replacement or an unbound invocation.

The outer process-identity reads use only `/proc/PID/stat`, `status` and
`cgroup`; start time is read on both sides of each owner/membership observation
to reject PID reuse. Required read failures are fatal. It does not request
ptrace access, read another user namespace's protected namespace links, or
gain extra privileges. The supervisor and native fixture keep their complete
original in-namespace LSM, namespace, capability and read-only-mount checks.
Linux namespace-link reads use `PTRACE_MODE_READ_FSCREDS`, which can refuse
an ordinary caller across a system-manager-created user namespace even with
matching numeric UID. This source-level restriction motivated the narrower
outer reader. The 9c5 and 35b2 runs recorded successful ordinary-UID live
binding, but their complete component observers still failed as described below.

After the original supervisor and native wait have completed, the observer
accepts one of two explicitly different terminal observations, twice around
another complete manager observation:

- `retained_empty_original`: the same still-open original descriptors and
  original pathname inode remain present, and each fresh read of the original
  events descriptor reports `populated=0`.
- `removed_original_kernel_object`: both original, live-opened descriptors
  retain their device/inode/mode/mount identity. The directory's link must be
  its exact original path plus ` (deleted)`. The events link must be either
  its exact original path or that path plus ` (deleted)`. A fresh read of
  that original events descriptor must fail with `ENODEV`, and an exact
  reopening of the original directory path must fail with `ENOENT`.
  The same manager invocation must be successfully exited with empty
  `ControlGroup`. This records removal from the user-visible cgroup hierarchy;
  the held descriptors still retain kernel references. It does not report an
  actual `populated=0` read or completion of all kernel resource cleanup.
  A retained parent directory, replacement path, unrelated link spelling,
  other read error, changed invocation or failed/unfinished process is refused.

Systemd prunes the cgroup on its `SERVICE_EXITED` transition even when
`RemainAfterExit=yes`; retaining the service does not retain an empty cgroup.
The Ubuntu Azure source for `7.0.0-1020.21~24.04.1` and `.2` refuses
userspace-visible tasks and online children during cgroup removal. Its task
iterator can omit `PF_EXITING` tasks with no live threads, while remaining
kernel work and subsystem cleanup finish later. Consequently removal is
different from observing the population counter at zero. The official
source commits are `69c370d6a1a83a7323ed753cb0e1f919b6bfb08e` and
`751d253cc988566d242a5a16a04ed7dc2cff548b`; the eight reviewed VFS, kernfs,
cgroup and proc-FD files are byte-identical across these revisions. The run
recorded the matching kernel ABI and image version, but did not record a
full package revision or a kernel-binary-to-source build proof.

VFS `d_path()` tests the queried dentry itself for its deleted suffix;
it does not propagate an ancestor's suffix into every child path. A directory
`rmdir` can unhash the directory while its still-open events file keeps a
hashed dentry. kernfs separately deactivates and removes its nodes. This
explains the two allowed exact events spellings without treating either
string as sufficient proof of removal. `ENODEV` alone is also insufficient:
a released open-file or an individually hidden/inactive file can produce it.
The original directory's deleted link, both pinned identities, exact-path
absence and same-invocation completion remain mandatory. A missing pathname
or empty `ControlGroup` alone satisfies neither observation. The driver does
not use `st_nlink=0` as removal evidence.

Before validating each terminal observation, the driver now saves the exact
sample it will judge: both original descriptors' readlink/device/inode/mount
values, the original events reread or its actual error, and the exact-path
reopen result. Reopened descriptors are closed even when metadata reads fail.
Each complete snapshot is limited to 32 KiB and saved atomically both as a
separate artifact file and in the final report; over-limit or failed evidence
writes refuse the component. Each operation is sampled once, including on
failure. The 35b2 evidence-retention change preserved all 9c5 conditions.
This candidate changes only the deleted branch's events-link spelling as
specified above; the directory suffix and all other terminal checks remain.

The driver then cleans up only the original unit. It retains complete per-command streams,
the original native streams, source identities, before/after host restriction
values, supervisor evidence, loaded unit properties and bounded unit/kernel
journals. An exception, timeout, incomplete stream, changed source, missing
kernel observation, cleanup failure or output over the fixed bound is a failure.

The component supervisor has an 8-second observation/handshake/exec deadline. The
system unit has an independent 20-second RuntimeMaxSec guard; stopping the
owned unit preserves the 10-second TimeoutStopSec. The outer driver has a
25-second unit-observation window and each helper has a finite timeout. These
are diagnostic budgets, not a change to any original Worker deadline. Responsive
kernel/syscalls and the GitHub runner's trusted host operator remain assumptions.

## Original experiment result retained

Run [50841727632](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50841727632)
on the exact `45ff4e1a569fdff5efff22995c70c74f796d3071` head remains FAILED.
Its supervisor recorded `COMPONENT_EXECUTED`: the original sealed 464-byte
image actually ran as UID/GID 1001, returned 37, produced the complete expected
64 stdout bytes and 8 stderr bytes, and retained the observed private
namespaces, zero capabilities, no-new-privileges and read-only cgroup mount.
The outer validator then refused the same invocation's empty `ControlGroup`
after exit. It did not obtain two empty population observations or complete
its final source-byte check. Cleanup and the unchanged host-policy comparison
did complete. No qualification flag is retroactively changed by this correction.

Original artifact `17455819240` is 15,263 bytes with SHA-256
`ff2c392081fc8c45d1950b86bf32892d8bd056067b4304a50532582330c71cd1`.

The subsequent exact 9c5 run
[50850655017](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50850655017)
also remains FAILED. Ordinary UID 1001 successfully bound supervisor PID
2169/start 3477 and both original cgroup descriptors before acknowledging
readiness. Native PID 2173 then completed the same sealed execution and
isolation observations. The outer observer reached `ENODEV` from seeking the
original events descriptor, then refused the requirement that both descriptor
links end with `(deleted)`. The actual failing link strings were not retained
in that version, so neither their contents nor which link failed is inferred.
The pathname reopen was not reached. The subsequent 35b2 correction recorded
those missing values while preserving that refusal. Original artifact `17459527503` is
17,987 bytes with SHA-256
`892c7f30291eba733ecf7a0fe6e2caab4880b83750da5b9eb396fdb8db4b6a48`.

The exact 35b2 run
[50853410025](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50853410025)
also remains FAILED. Its first terminal snapshot recorded the original
directory path plus ` (deleted)`, the original events path without that
suffix, unchanged identity fields for both pinned descriptors, original
events `ENODEV` and exact-directory `ENOENT`. The native image had executed
and been waited, and the same manager invocation had exited successfully.
The observer refused its both-deleted link requirement. It did not reach a
second terminal observation or the final source-after check. No later
candidate retroactively supplies those missing stages. Original artifact
`17461091353` is 19,687 bytes with SHA-256
`dd00306e05f842451405624080fde15024c331a0d210247681f981d19bcc2dca`.

## Claims deliberately kept false

Every report keeps Worker qualification, original user-manager route
qualification, original owner protocol exercise, installed-lane qualification,
cold qualification, default routing and whole-stack qualification false.
`COMPONENT_PASSED` means only that this precise hosted component executed under
the observed system-manager boundaries and completed its own cleanup.

A production installation lane would still require explicit manager-scope
binding in JobRecord/FrozenOwner, status/cancel/terminal/collection consumers,
an authenticated and bounded administrator installation channel, the original
eight Worker custody cases, and exact-pair product qualification. In
particular, this component's hierarchy-removal observation cannot replace a
Worker contract requiring actual zero-population reads or stronger resource
quiescence. This diagnostic neither implements nor authorizes that installation.

## Offline controls

`python3 -B hia/authoring/worker_system_manager_probe_v1/source_tests.py` runs
50 offline tests. They never create a systemd unit, execute the ELF, or change
host policy. They cover source/owner refusal, actual-versus-requested isolation,
complete original unit observation, native birth/output framing, timeout
cleanup and preservation of both partial streams without truncation or PASS.
The sequence control drives the actual outer driver through an initial absent
unit, invocation A, replacement B, and cleanup observation B; it requires
failure while retaining A and verifies that no stop/reset command targets B.
A second sequence observes B only after stopping A and refuses any reset or
successful cleanup claim for that replacement.
Additional controls reproduce the original exited/empty-ControlGroup refusal;
require live PID/start binding before acknowledgement; reject changed cgroup
inodes, recreated paths, incomplete deleted-descriptor evidence and arbitrary
read errors; preserve the original handshake deadline; and run the full driver
through live binding, removal observation and replacement-invocation refusal.
A small ordinary temporary-file test checks real Linux deleted-descriptor
identity behavior. It does not remove a cgroup or qualify cgroup kernel behavior.
The outer-reader controls also refuse missing owner fields, required-file
permission failures, owner/cgroup drift and PID reuse during an observation;
they verify that no cross-userns namespace-link read is attempted.
The evidence-retention controls require the original bad-link refusal while
checking that exact sampled values were already saved, preserve original
descriptor permission errors, and refuse oversized or unwritable snapshots.
The terminal-spelling controls accept both exact events spellings only with
the deleted original directory, preserve the observed spelling without
fabricating a population value, and reject file-only inactivity, unrelated
paths and wrong descriptor identities. They reject descriptor drift after a
successful first removal observation and drive the actual outer driver
through a removed-to-retained state change between its two observations.
The original retained-`populated=1` refusal remains covered.

## Primary platform references

- https://documentation.ubuntu.com/release-notes/24.04/
- https://gitlab.com/apparmor/apparmor/-/issues/585
- https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html
- https://github.com/systemd/systemd/blob/v255.4/src/core/exec-invoke.c
- https://github.com/systemd/systemd/blob/v255.4/src/core/service.c
- https://github.com/systemd/systemd/blob/v255.4/src/core/cgroup.c
- https://github.com/actions/runner-images/blob/ubuntu24/20261129.29/images/ubuntu/Ubuntu2404-Readme.md
- https://git.launchpad.net/~canonical-kernel/ubuntu/+source/linux-azure/+git/noble/tree/kernel/cgroup/cgroup.c?id=751d253cc988566d242a5a16a04ed7dc2cff548b
- https://git.launchpad.net/~canonical-kernel/ubuntu/+source/linux-azure/+git/noble/tree/fs/kernfs/file.c?id=751d253cc988566d242a5a16a04ed7dc2cff548b
- https://git.launchpad.net/~canonical-kernel/ubuntu/+source/linux-azure/+git/noble/tree/fs/kernfs/dir.c?id=751d253cc988566d242a5a16a04ed7dc2cff548b
- https://git.launchpad.net/~canonical-kernel/ubuntu/+source/linux-azure/+git/noble/tree/fs/d_path.c?id=751d253cc988566d242a5a16a04ed7dc2cff548b
- https://git.launchpad.net/~canonical-kernel/ubuntu/+source/linux-azure/+git/noble/tree/fs/dcache.c?id=751d253cc988566d242a5a16a04ed7dc2cff548b
- https://git.launchpad.net/~canonical-kernel/ubuntu/+source/linux-azure/+git/noble/tree/fs/namei.c?id=751d253cc988566d242a5a16a04ed7dc2cff548b
- https://git.launchpad.net/~canonical-kernel/ubuntu/+source/linux-azure/+git/noble/tree/include/linux/dcache.h?id=751d253cc988566d242a5a16a04ed7dc2cff548b
- https://github.com/torvalds/linux/blob/v6.8/fs/kernfs/inode.c
- https://github.com/torvalds/linux/blob/v6.8/fs/proc/namespaces.c
- https://github.com/torvalds/linux/blob/v6.8/security/commoncap.c
- https://apparmor.net/man/4.1/apparmor.d/

## Explicit owned-parent experiment

The original [036a component run](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50857498249)
passed sealed native execution, original invocation binding, complete output and
cleanup. Its original service cgroup was removed. That record contains no
successful `populated=0` read and remains separate from Worker qualification.

The next component uses `--owned-parent`. Its randomly named service and flat
parent slice share one exact token. The service must be absent before launch.
A read-only query synthesizes a valid, unstarted slice on systemd v255, so the
parent must instead have no fragment, source, drop-in, transient definition,
previous invocation or materialized cgroup. An actual path open must return
ENOENT; permission failures and existing kernel objects are refused.
Before the supervisor can acknowledge native execution, the driver binds the
live service, the parent slice invocation, both original cgroup descriptors,
the actual read-only boundary seen by the supervisor and the complete readiness
record. A sibling, nested, foreign, removed or replacement scope is refused.

The parent remains an active slice with `StopWhenUnneeded=no`. Systemd v255's
[empty-event handler](https://github.com/systemd/systemd/blob/v255/src/core/cgroup.c)
prunes inactive or failed units and otherwise invokes a type-specific handler.
The [slice vtable](https://github.com/systemd/systemd/blob/v255/src/core/slice.c)
has no empty-event handler. Its active state is excluded from
[unit garbage collection](https://github.com/systemd/systemd/blob/v255/src/core/unit.c).
These source facts motivate the experiment; the hosted kernel observations
still determine the result.

After the exact original service completes, two independent parent observations
must read `populated=0` through the retained original events descriptor. Both
reads require unchanged descriptor and reopened-path identities and the same
active manager invocation. Parent removal, ENODEV, ENOENT, an unreadable event
or a changed manager identity cannot substitute for zero population. The
original child-cgroup observations are retained separately. Parent cleanup
occurs only after original service cleanup, a fresh third zero-population and
original-descriptor check in a separate cleanup evidence slot, and another
invocation check. A live, replaced or unreadable parent is never stopped.

The original 8-second supervisor deadline, 20-second service limit, 25-second
driver observation deadline, output bounds and 50 source controls remain.
Sixteen additional offline parent controls cover the new identity and zero-read
refusal boundaries. The dedicated workflow runs both suites and retains their
complete logs. A successful component still does not exercise the selected
Worker's original owner protocol or the full eight-case Worker gate; all nine
existing qualification and policy-change flags remain false.

### Original prelaunch refusal and corrected admission

The original [5a6c run](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50865453237)
passed all 50 original and 13 parent controls, then refused before any launch.
Its complete parent query was `loaded/inactive/dead`, with empty ControlGroup
and InvocationID. The original requirement for LoadState=not-found incorrectly
treated systemd's synthesized slice object as an occupied execution scope.
`unit_load_fragment_and_dropin(..., false)` in the linked v255 unit source
explicitly admits slice units without a fragment. The corrected prelaunch
check independently requires absent configuration, absent prior activation,
and an actual absent cgroup path. Existing, active, configured, transient,
replaced and unreadable scopes remain refusals. The original failed run and
its four complete stdout/stderr streams remain retained.

### Original zero-population result and stopped-parent cleanup

The exact [ea46 run](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50866804929)
passed 50 original and 15 parent controls. Its original sealed image executed
and returned 37. Two terminal reads and the separate pre-stop cleanup read
all observed `populated=0` on the same live-opened parent directory and events
objects, under the same parent invocation. The complete source and host-policy
comparisons also passed. The run remains FAILED: after a successful parent
stop, the read-only manager query synthesized another inactive slice with
empty InvocationID, and the original cleanup predicate refused it. The raw
artifact is `17466452992`, SHA-256
`4fc4673a5c60baea04ed9001cda80342a696cf36faf11d0bcca350c352f652ea`.

The corrected cleanup retains all three actual zero-population requirements.
After stopping the bound, empty parent, it additionally observes the still-held
original directory and events descriptors. Their exact identity, the original
directory's deleted link, events ENODEV and exact-path ENOENT must establish
`removed_original_kernel_object`. An empty manager InvocationID is accepted
only as a synthesized inactive representation, never as a replacement for the
original kernel object. The manager must still be inactive, unconfigured and
have empty ControlGroup; a foreign nonempty invocation is refused. A retained
empty kernel object is insufficient for this cleanup stage. The complete
post-stop sample is recorded separately before evaluating its removal result.
The offline full-driver controls include a retained object and a foreign
manager after stop, and preserve failures and all nine false flags.
