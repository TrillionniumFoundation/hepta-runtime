# Administrator-pinned trust for execution SSH

Status: UNQUALIFIED_DRAFT. This candidate is based on Runtime commit
692be734bc5cf6623912a972e10bcdf8758d9c98. No source commit, formatting,
compilation, tests, private SSH session, or hosted qualification is claimed by
this document. The original 692be + 53e pair and its independent qualification
remain unchanged.

## Configuration

A configured host can select these two administrator-only fields together:

- ssh_known_hosts_file: an absolute path to a regular known-hosts file.
- ssh_known_hosts_sha256: the exact lowercase 64-character SHA-256 of its bytes.

The fields are both absent or both present. With both absent, serialization
omits both keys and the existing direct SSH argument sequence remains unchanged.
The opt-in requires a Linux controller. It can connect to an otherwise
supported configured remote platform; it does not change that host's execution
mode, command capabilities, caller tool parameters, or artifact roots.

The endpoint, user and port continue to come from the existing ssh_target
administrator value. An explicit ssh://user@127.0.0.1:port URI works without an
ambient SSH alias. A task-private SSH agent may supply authentication. This
capability introduces no private-key field, arbitrary SSH option list, new
caller argument, or change to HOME, global known_hosts or global SSH config.

## Exact trust bytes and lifetime

Before each new direct connection, the transport asynchronously opens, reads
and obtains metadata with tokio::fs, through the same descriptor opened with
O_NOFOLLOW and O_NONBLOCK. It requires an
owned-or-root regular file, a single link, no group/world write, and a length
between 1 byte and 1 MiB. The same-read buffer must match the administrator
digest; descriptor and pathname identity, size and timestamps must remain
stable during that read. Preparation uses the caller's original absolute
deadline, including before/after checks, and never starts a detached
preparation task. Timeout or caller cancellation drops the continuation before
SSH submission. Tokio can still finish a filesystem operation already sent to
its internal pool; this option does not claim hard cancellation of arbitrary
filesystem I/O.

The transport copies the verified buffer into a Linux memfd and requires the
write, grow, shrink and further-sealing seals. Asynchronous writes are flushed
before sealing; copied bytes are asynchronously read back and compared. The
conversion to the final owned File awaits any remaining Tokio file operation. OpenSSH receives the parent Runtime process's /proc/PID/fd/N
path, because the SSH client may close inherited extra descriptors. The
original direct child owner retains the snapshot, together with the existing
entry guard where one is present, through the actual child's completion and
reaping. A future request reads and checks the configured file again.

Selected execution SSH retains StrictHostKeyChecking=yes, BatchMode=yes,
ConnectTimeout=8 and ForwardAgent=no. It also uses -F /dev/null, only the
immutable UserKnownHostsFile, GlobalKnownHostsFile=/dev/null,
KnownHostsCommand=none, VerifyHostKeyDNS=no and UpdateHostKeys=no.
ControlMaster, ControlPath and ControlPersist are disabled for this selected
transport, preventing an ambient multiplexed connection from satisfying a
different trust choice. The original remote-command construction, deadlines,
capture limit, entry authorization and child owner remain in place.

Both new fields participate in the existing normalized Runtime configuration
and runtime_policy_digest. They are also covered by the existing file-origin
configuration receipt. No installation or observation cache is assigned the
identity of another trust selection.

## Existing transport boundaries

Runtime-mode remote filesystem helpers already dispatch through
runtime::ssh::run_python_json; they therefore use the selected direct trust
for those requests. Standalone SFTP outside Runtime configuration remains its
existing separate interface.

The optional read-only observation pool has its own explicit profile and trust
pins, and checks the Runtime policy digest. Its authorization does not grant
the direct execution transport authority and is not used by this option.
The private integration does not start an observation pool.

## Necessary validation

The candidate authors nine filesystem/command/lifetime controls and three
configuration identity controls. They cover the unchanged default argv,
the selected fixed options, same-read pin failures, symlink/hardlink/FIFO and
mode refusal, byte bounds, sealed snapshot behavior, original child custody,
paired selection, and configuration digest separation. Three new controls
exercise the actual production deadline wrapper with a real sealed snapshot,
drop that owning future to check cancellation, and call the actual capture
entry with an expired deadline to ensure its entry callback cannot run. These
tests introduce no production-only test hook. They are authored tests, not
claimed passes or a live SSH test.

Before publication, the candidate still requires an exact full-tree inventory
of HostConfig literals and all ssh_base call sites, formatting and official
identity generation, actual Rust compilation in both feature modes and the
new controls. The real private integration must launch a task-owned,
nonprivileged loopback sshd with a task-private host key, client key, agent and
known-hosts file, then exercise the real public Runtime stdio adapter against
the exact selected Hepta source. Its method must retain original raw streams,
source/tool/config/trust identities, the selected HIA owner receipts and fresh
proof artifacts, original request budgets, replay checks, and explicit cleanup
of its own processes and paths. It must not bypass the original hosted guard
and label a private result as a GitHub workflow pass.

This capability alone does not qualify a new HIA producer, change a Core or
machine-code claim, enable ARM execution/adoption, or close the REA ledger's
229 OPEN / 0 qualified entries.
