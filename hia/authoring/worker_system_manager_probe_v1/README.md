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
non-hosted environments and a root caller. It creates only one uniquely named
transient system unit and stops/resets only that original owned unit.
The dedicated prefix keeps this component experiment outside the existing
Rust workflow's broad `experiment/**` trigger. No original CI filter changes.

The unchanged production base is Runtime
`20d53862ccc10effe84612f248a9514c752c30e2`. This evidence-only correction is
based on experiment commit `9c5ffac8f3bcccf65b524df013132be8b7870be0`, whose
parent is the original `45ff4e1a569fdff5efff22995c70c74f796d3071` experiment.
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
outer reader. The 9c5 run recorded successful ordinary-UID live binding, but
the complete component observer still failed as described below.

After the original supervisor and native wait have completed, the observer
accepts one of two explicitly different terminal observations, twice around
another complete manager observation:

- `retained_empty_original`: the same still-open original descriptors and
  original pathname inode remain present, and each fresh read of the original
  events descriptor reports `populated=0`.
- `removed_original_kernel_object`: both original, live-opened descriptors
  retain their device/inode/mount identity but the kernel labels their paths
  deleted, a fresh read of that original events descriptor fails with
  `ENODEV`, and an exact reopening of the original path fails with `ENOENT`.
  The same manager invocation must be successfully exited with empty
  `ControlGroup`. This is a removal observation, not a fabricated zero
  population read. A replacement path, live descriptor, other read error,
  changed invocation or failed/unfinished process is refused.

Systemd prunes the cgroup on its `SERVICE_EXITED` transition even when
`RemainAfterExit=yes`; retaining the service does not retain an empty cgroup.
The Linux cgroup removal path refuses populated cgroups and live children,
and kernfs returns `ENODEV` when a new read cannot acquire an active reference
to the removed original object. A missing pathname or empty `ControlGroup`
alone satisfies neither observation. The driver never uses `st_nlink=0` as
removal evidence because kernfs can recompute the directory's link count.

Before validating each terminal observation, the driver now saves the exact
sample it will judge: both original descriptors' readlink/device/inode/mount
values, the original events reread or its actual error, and the exact-path
reopen result. Reopened descriptors are closed even when metadata reads fail.
Each complete snapshot is limited to 32 KiB and saved atomically both as a
separate artifact file and in the final report; over-limit or failed evidence
writes refuse the component. Each operation is sampled once, including on
failure. This changes evidence retention only: all 9c5 success conditions,
including both required `(deleted)` suffixes, remain in force.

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
The pathname reopen was not reached. This correction records those missing
values without relaxing that refusal. Original artifact `17459527503` is
17,987 bytes with SHA-256
`892c7f30291eba733ecf7a0fe6e2caab4880b83750da5b9eb396fdb8db4b6a48`.

## Claims deliberately kept false

Every report keeps Worker qualification, original user-manager route
qualification, original owner protocol exercise, installed-lane qualification,
cold qualification, default routing and whole-stack qualification false.
`COMPONENT_PASSED` means only that this precise hosted component executed under
the observed system-manager boundaries and completed its own cleanup.

A production installation lane would still require explicit manager-scope
binding in JobRecord/FrozenOwner, status/cancel/terminal/collection consumers,
an authenticated and bounded administrator installation channel, the original
eight Worker custody cases, and exact-pair product qualification. This
diagnostic neither implements nor authorizes that installation.

## Offline controls

`python3 -B hia/authoring/worker_system_manager_probe_v1/source_tests.py` runs
48 offline tests. They never create a systemd unit, execute the ELF, or change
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

## Primary platform references

- https://documentation.ubuntu.com/release-notes/24.04/
- https://gitlab.com/apparmor/apparmor/-/issues/585
- https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html
- https://github.com/systemd/systemd/blob/v255.4/src/core/exec-invoke.c
- https://github.com/systemd/systemd/blob/v255.4/src/core/service.c
- https://github.com/systemd/systemd/blob/v255.4/src/core/cgroup.c
- https://github.com/torvalds/linux/blob/v6.8/kernel/cgroup/cgroup.c
- https://github.com/torvalds/linux/blob/v6.8/fs/kernfs/file.c
- https://github.com/torvalds/linux/blob/v6.8/fs/kernfs/inode.c
- https://github.com/torvalds/linux/blob/v6.8/fs/proc/namespaces.c
- https://github.com/torvalds/linux/blob/v6.8/security/commoncap.c
- https://apparmor.net/man/4.1/apparmor.d/
