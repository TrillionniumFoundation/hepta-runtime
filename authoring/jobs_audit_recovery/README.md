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

## Read-only diagnosis of an active intent

Build the separate **`hia-audit-inspect`** ELF by passing `--inspect` to
both `author.py` and `package.py` and compiling the emitted
`jobs_audit_inspection.hepta` instead. The inspection ELF does not contain
the recovery write-effect dispatcher. Lend the same admitted directory on fd
3. The input is exactly 128 bytes followed by EOF: `HIAIRQ01` and 120 zero
bytes. No path, host, key, digest, or request is supplied or printed.

Inspection opens the audit file read-only and takes its nonblocking exclusive
lock, without acquiring controller ownership. It checks the fixed nofollow
active marker against the named audit inode, looks for its one ordinary
reservation alias, and reconstructs the exact v1 intent row. It checks the
reserved starting boundary, counts exact complete rows, and identifies a
matching partial row. Before reporting, it checks that the named stream,
directory, and marker have not changed. Only up to 4 MiB of directory entries
and 8 MiB of audit bytes from the reserved offset are inspected; exceeding
either bound makes the classification inconclusive.

The reply has magic `HIAIRW01`, a u64 status, and fourteen u64 words: audit
device, inode and extent; marker device, inode and link count; reserved
offset, job creation time (ms), original PID, audit time (ms) and row length;
trailing line length from the scan, directory bytes inspected, and reserved
zero. Unobserved fields are zero. Status **2** zeroes all detail words.

| Status | Interpretation |
| --- | --- |
| 0 | No active marker; this does not certify the audit tail. |
| 1 | A named reservation is consistent and its row has not started. |
| 2 | Refused: held lock, I/O error, invalid input, or changing identity. |
| 3 | Missing or unexpected reservation alias/link count. |
| 4 | Invalid marker, journal header, or reconstructed row length. |
| 5 | The audit boundary, trailing bytes, or repeated exact row conflict with the reservation. |
| 6 | Exact trailing prefix of the uniquely identified intended row. |
| 7 | Exactly one complete matching intent row. |
| 8 | A scan bound was reached before the classification was complete. |

Exit 0 means a diagnostic record was produced, **not** that replay was
authorized or that a launch occurred. Exit 2 means refused, and exit 65
without a record means a mechanical framing/effect failure. Statuses 1, 6
and 7 describe the observed files; only the existing bridge with the original
request can check the request binding, deadline, and launch state. A missing,
malformed, or mismatched reservation is not permission to truncate, clear
the marker, replace it, or submit a fresh job.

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
