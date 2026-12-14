# HIA Worker cgroup evidence component

This private Linux x86-64 component does not yet change the ordinary Worker
launcher, status reader, installed-release helper, or garbage collection.
It builds on Runtime 05205a89d99cfd6686a15e7e82f83e817a2c354a.

The existing exit witness binds complete exit bytes and publication barriers.
A leader exit and completed output do not establish that every descendant has
exited. A real finite experiment observed MainPID=0 and SubState=exited while
the original cgroup still had populated=1. After the detached benign child
exited, the same InvocationID and cgroup inode had populated=0.

## Implemented boundary

The new src/mcp/runtime/hia_worker_terminal.py captures the supervisor's actual
kernel cgroup before Worker spawn. It binds the original job, launch nonce,
request and installed-release digests, unit, InvocationID, supervisor start
identity, boot, cgroup namespace, and cgroup filesystem device/inode.

The private observer accepts complete original bytes from the existing pinned
job reader. It checks a closed origin and full-byte exit witness, the retained
unit before and after observation, actual cgroup-v2 filesystem type, unchanged
device/inode, two hierarchical populated=0 observations, and the original
deadline. It accepts only the initial successful-job profile: exit zero,
cancelled=false, timed_out=false, complete durable output, and no explicit
unknown outcome.

Expected digests must come from the retained FrozenOwner and JobRecord. Neither
function is an MCP tool. Missing captures, live descendants, missing or reused
units, changed identities, ambiguous terminal records, or expired budgets
refuse. Old 052 jobs cannot acquire a pre-spawn origin retrospectively.

The output is evidence only. It explicitly grants neither lease release nor
installation deletion. It does not claim business functional correctness.

## Actual finite checks

| Original job | Result |
| --- | --- |
| 1a271de08a3-10ced-1569f | Initial experiment: 22 actual observations |
| 1a271e87f88-10ced-156f3 | First component variant: 25 checks |
| 1a271ea8fa7-10ced-1570a | Final component variant: 27 checks |

All three outer jobs exited zero without timeout. Each experiment stopped only
its explicitly identified owned unit. The actual kernel/component test captures
the origin before spawning a benign child in a new session, refuses while that
child remains alive after the main process exits, and accepts once its original
cgroup becomes empty. It also rejects changed origin/subject/request identities,
altered complete exit bytes, a matching witness over an undurable exit, duplicate
fields, expired deadlines, and reuse after the owned unit is collected.

Independent source review found that the old producer can record exit zero
together with cancelled or timed_out. The final variant requires both exact
Boolean false values and adds two matching-witness refusal controls. Optional
status_authoritative/effect_outcome fields remain compatible with the original
normal producer. The first variant's original result remains archived.

Request, installed-release subject, and domain terminal records in these
component tests are synthetic fixtures. The kernel cgroup, systemd invocation,
supervisor identity, and finite child are real. These checks do not qualify an
actual native Worker, lease-release consumer, or production deployment.

## Integration still required

For newly selected Workers only, retain the systemd unit with
RemainAfterExit=yes, Restart=no, KillMode=control-group,
ProtectControlGroups=yes, NoNewPrivileges=yes, and Delegate=no.
Unsupported or detached launch must refuse before Worker spawn.

Capture and durably publish the origin under the existing private job directory
before the sole Worker spawn, within its original deadline. A later private
observer must consume the original request, started owner, origin, exit and
witness through descriptor-relative reads. Preserve all existing CPU, memory
and time budgets.

A separately reviewed consumer must combine this component with the complete
FrozenOwner and JobRecord, authenticate the original controller/host authority,
serialize the native ledger transition, and qualify restart/crash behavior.
Current selection, rollback references, other leases and full installation
custody remain additional reclamation conditions. Retained-unit cleanup also
needs that owner protocol; this module does not stop units.

## Trust and limits

Linux documents cgroup.events population as hierarchical. The observation
assumes trusted controller ownership prevents repopulation and that the host
operator has not moved work outside the original cgroup. Two empty samples are
not a proof against a hostile operator. ProtectControlGroups does not prevent
arbitrary same-UID requests to other host services.

The pinned Python observer/supervisor, libc query, systemd manager, Linux kernel,
private storage and host operator are trusted. Fixed observation budgets assume
a responsive local kernel; they are not hard real-time guarantees. This is not
an arbitrary native-code sandbox, power-loss proof, another-platform backend,
or absolute safety claim.

Primary semantics:
- https://docs.kernel.org/admin-guide/cgroup-v2.html
- https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html
- https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html

Original sources, harnesses, results, fixture bytes and outer terminal
observations are in docs/audit/evidence/worker-cgroup-20261213-38b4/.
