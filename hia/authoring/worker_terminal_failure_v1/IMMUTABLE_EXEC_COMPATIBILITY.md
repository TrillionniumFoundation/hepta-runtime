# Immutable execution compatibility observation

The original Ubuntu 24.04 Worker result remains authoritative. Its complete
sealed executable and stdin checks, loaded-unit requirements, keeper recovery,
all existing source controls, runner matrix and time budgets are unchanged.
This separate observation runs after that qualification and retains another
report; it never converts a failed Worker run into a qualified run.

The observer requires the retained first `failed` business fixture and the
reviewed current `_hr_seal` source bytes. It creates one fresh user unit with
the original isolation and resource properties, plus an eight-second unit
lifetime bound. It records the actual child AppArmor context and executes the
same fixture bytes from a connected ordinary file and a sealed memfd. The
ordinary-file control is explicitly mutable and is never a production fallback.
An fs-verity candidate is attempted only on a newly created file belonging to
this diagnostic. The observer never changes mount features, host profiles,
capabilities or permissions on existing files. If per-file fs-verity succeeds,
it verifies the actual flag, full bytes, denied write opens and truncation while
the file still has mode 0600, then tries the connected descriptor after chmod
0500. This is a capability observation, not a new Worker execution contract.

Missing fixture bytes, changed source, unsupported filesystem capabilities,
missing user manager, exec refusals and incomplete unit observations remain
explicit in the report. A successfully written diagnostic report does not mean
that its execution candidates succeeded. The observer records its own host and
unit identity and never presents a later process as the original failed child.
Only its own fixtures and the unit with its unique name and description are
cleaned up. All original qualification inputs are read again before completion.

The reviewed Linux v7.0 AppArmor implementation resolves the actual
`bprm->file->f_path` during execution. Its path resolver rejects an internal
mount without a connected-path policy; changing only the userspace descriptor
spelling therefore does not establish a compatible execution representation.
See the primary sources [domain.c](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/domain.c)
and [path.c](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/path.c).
The [kernel fs-verity documentation](https://www.kernel.org/doc/html/latest/filesystems/fsverity.html)
describes per-file immutability and the required filesystem capability.
A supported immutable connected
file could be a separately qualified design, but this observation neither
enables it nor replaces the existing seals=15 contract.
