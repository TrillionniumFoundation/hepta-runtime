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

The experiment parent is Runtime `20d53862ccc10effe84612f248a9514c752c30e2`.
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

The outer observer binds the first retained system-manager unit's InvocationID
once. Every subsequent observation must preserve it, and cleanup refuses a
replacement invocation or a unit for which no original invocation was bound.
It binds the
supervisor PID, owner, ControlGroup and all boundary properties; verifies two
empty population observations from the same cgroup inode after both processes
finish; then cleans up only that unit. It retains complete per-command streams,
the original native streams, source identities, before/after host restriction
values, supervisor evidence, loaded unit properties and bounded unit/kernel
journals. An exception, timeout, incomplete stream, changed source, missing
kernel observation, cleanup failure or output over the fixed bound is a failure.

The component supervisor has an 8-second observation/exec deadline. The
system unit has an independent 20-second RuntimeMaxSec guard; stopping the
owned unit preserves the 10-second TimeoutStopSec. The outer driver has a
25-second unit-observation window and each helper has a finite timeout. These
are diagnostic budgets, not a change to any original Worker deadline. Responsive
kernel/syscalls and the GitHub runner's trusted host operator remain assumptions.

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
22 offline tests. They never create a systemd unit, execute the ELF, or change
host policy. They cover source/owner refusal, actual-versus-requested isolation,
complete original unit observation, native birth/output framing, timeout
cleanup and preservation of both partial streams without truncation or PASS.
The sequence control drives the actual outer driver through an initial absent
unit, invocation A, replacement B, and cleanup observation B; it requires
failure while retaining A and verifies that no stop/reset command targets B.
A second sequence observes B only after stopping A and refuses any reset or
successful cleanup claim for that replacement.

## Primary platform references

- https://documentation.ubuntu.com/release-notes/24.04/
- https://gitlab.com/apparmor/apparmor/-/issues/585
- https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html
- https://github.com/systemd/systemd/blob/v255.4/src/core/exec-invoke.c
- https://apparmor.net/man/4.1/apparmor.d/
