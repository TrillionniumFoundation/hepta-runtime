# Offline HIA audit-tail recovery (Linux x86-64)

The ordinary writer refuses a trailing record without a newline. This tool
gives the audit owner an explicit way to preserve and remove just that
uncommitted suffix. It does not edit complete lines, validate their JSON,
recover an active native intent, or install itself into a public handler.

Run only on an admitted state directory. Lend the executable that directory
on **inherited fd 3**. The program verifies ordinary private directories and
a private, single-link audit file, opens the fixed names relative to those
descriptors, and takes the same nonblocking exclusive lock as the writers.
A held lock, a pending intent marker (including a dangling link), or any
unmatched file identity is a refusal. An active intent must be replayed using
its original request. A legacy writer that does not take the lock must be
stopped or replaced before this recovery is eligible.

## Two invocations

1. **Prepare** copies the entire file, including its torn suffix, to the
   private `.events-recovery-v1-<device>-<inode>-<extent>-<boundary>-`
   sidecar in the audit directory. Each numeric part has 16 lowercase hex
   digits. A preexisting partial copy can be resumed only after it matches the
   exact source prefix. The tool syncs the sidecar and directory, verifies both
   files and their names, and returns the proposed boundary and both identities.
   It cannot truncate the stream.
2. Review the preserved file and the proposed boundary. **Commit** uses the
   returned identities unchanged. It reopens the existing sidecar without
   creating or extending it, resyncs it and its directory, and compares every
   original byte. Only then does it truncate the original inode to the
   last complete newline and sync the data. The sidecar remains recoverable.
   If the truncate succeeds but the final data sync fails, the response is
   **unknown**, not permission to retry with a new boundary.

This protocol is offline and fixed-width. Standard input must contain exactly
128 bytes followed by EOF. Field zero is eight ASCII bytes; the remaining
fields are unsigned 64-bit little-endian words carrying native stat bit patterns.

| Offset | Request | Receipt |
| --- | --- | --- |
| 0 | `HIARRQ01` | `HIARRW01` |
| 8 | 0 prepare, 1 commit | status below |
| 16–40 | Zero for prepare; copy from prepared receipt for commit | Audit device, inode, original extent, retained boundary |
| 48–72 | Same | Audit mtime sec/nsec and ctime sec/nsec |
| 80–120 | Same | Sidecar device, inode, mtime sec/nsec, ctime sec/nsec |

Receipt statuses: **0** already clean, **1** recovered, **2** refused,
**3** prepared, **4** unknown after truncate. Exit 0 accompanies clean,
recovered, and prepared; exit 2 accompanies refusal, exit 3 accompanies unknown.
A mechanical framing failure can return exit 65 without a receipt. Never
treat absent output as success or remove the only preserved sidecar.

## Build

```sh
python3 -I -S -B authoring/jobs_audit_recovery/author.py \
  --hepta /path/to/hepta-author --output /path/to/new/authored
```

Compile the emitted `jobs_audit_recovery.hepta` with an admitted native compiler
using the `history.v1` callable-module profile (no standalone wrapper).
Then package the exact manifest and module image:

```sh
python3 -I -S -B authoring/jobs_audit_recovery/package.py \
  --authored /path/to/authored --manifest /path/to/native/manifest.json \
  --manifest-sha256 <independently-admitted-manifest-sha256> \
  --output /path/to/new/package
```

The shipped candidate executable is static. Python, the assembler, and the
linker are build tools only. Installation, policy and public routing are
separate from this offline recovery candidate.
