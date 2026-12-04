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
unmatched file identity is a refusal. Even an empty or newline-complete stream
is reported clean only after syncing the held stream and rechecking its full
identity and timestamps, its nofollow name, the admitted audit directory name,
and absence of the nofollow active marker. An active intent must be replayed using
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
   last complete newline and sync the data. Before reporting recovered, it
   checks the held stream's identity and retained length, its nofollow name
   against the post-truncate stat, the held and named original full sidecar,
   the admitted audit directory name, and absence of the nofollow active marker.
   The sidecar remains recoverable. If the truncate succeeds but the final
   data sync or any of these final checks fails, the response is **unknown**:
   the truncate has already happened. This is not permission to retry with
   a new boundary.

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

## Native terminal boundary regression

`tests/hia_native/jobs_audit_recovery_terminal.py` runs the packaged recovery
ELF on its own private fixtures. On Linux x86-64 it ptraces only its own child
and stops at the successful `fdatasync` exit of the actual held audit inode.
It then replaces a name, changes a stream, introduces a marker, or removes or
replaces the preserved sidecar before the native program resumes. The original
18 invocations and the two sidecar cases make 22 native invocations, each with
the original 20-second limit. Requests, receipts, stderr, syscall boundary
observations, and the final report remain in the new output directory.

Build the recovery mode with the unchanged `author.py`, an admitted
`history.v1` callable compiler, and `package.py`. Supply the expected digests
from their retained, reviewed producer receipts. The test checks the full
physical author input inventory, emitted source, native manifest and image,
package kernel, and full executable before and after running; it does not
accept the executable's observed digest as its own expected identity.
At the initial exec trap of each child it also opens that child's
`/proc/<pid>/exe`, reads the complete actual executed ELF through the held fd,
and requires the same producer-bound bytes and SHA256 before continuing.

```bash
python3 -I -S -B tests/hia_native/jobs_audit_recovery_terminal.py \
  --runtime "$RUNTIME_SOURCE" \
  --source-sha256 "$RECOVERY_SOURCE_SHA256" \
  --authored "$AUTHORED_DIR" --author-sha256 "$AUTHOR_SHA256" \
  --manifest "$NATIVE_MANIFEST" --manifest-sha256 "$NATIVE_MANIFEST_SHA256" \
  --package "$RECOVERY_PACKAGE" --package-sha256 "$PACKAGE_SHA256" \
  --elf-sha256 "$RECOVERY_ELF_SHA256" --output "$NEW_CONTROL_OUTPUT"
```

Only the repaired terminal semantics pass: changed CLEAN paths must refuse;
changed commit paths after the actual truncate must report UNKNOWN and keep
the original prepared provenance. The unchanged prepare/commit path must
still succeed. The driver contains no historical ELF digest or alternate
success rule for the old defects. Keep the old failing report separately.
This checks an offline component and reports `whole_qualified: false`; it is
not installation, provider, or whole-runtime qualification.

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

## Preserve bytes when an intent cannot be replayed

Build **`hia-audit-export`** using `--export` in the author and packager and
compile the emitted `jobs_audit_export.hepta`. The exporter retains the same
source lock and identity checks as the inspector. It does not clear a marker,
modify the original stream or reservation, recreate an alias, or submit a job.
It can preserve evidence even when the mutating recovery tool must refuse.

The caller lends the admitted root on fd 3 and an empty, unsealed,
same-user `0600` memfd on fd 4 (create with `MFD_ALLOW_SEALING`). The input is
`HIAEFQ01` followed by 120 zero bytes and EOF. No pathname or destination is
provided. The only filesystem write effects are positioned writes and adding
seals on that anonymous fd. No raw audit data is sent to standard output.

The archive starts with a 256-byte `HIAEVA01` header, then the complete audit
stream, eligible marker bytes, and the original reservation basename if the
inspector verified it. Neither a symlink target nor an ordinary file made
visible by an unverified hard link is copied: unsafe markers contribute
metadata only. A multiply named marker's raw bytes require exactly two links
and a valid journal header bound to this audit stream. The tool refuses
streams above 64 MiB or eligible markers above 1 MiB rather than exporting a
truncated prefix. These are export bounds, not writer or replay limits.

All numbers are little-endian u64 words. Header offsets are:

| Offset | Archive fields |
| --- | --- |
| 0–16 | Magic, header size, total archive size |
| 24–56 | Audit/marker/basename byte counts, inspection status, marker kind |
| 64–112 | Audit dev/inode; marker dev/inode/link count, packed Linux mode and uid, original extent |
| 120–176 | Marker then audit mtime/ctime, each sec/nsec |
| 184–192 | Audit directory dev/inode |
| 200–248 | Reserved zeros |

Marker kinds: **0** absent, **1** raw bytes captured, **2** metadata only.
Before replying, the tool sets the four irrevocable seals (mask 15), reads
the entire sealed archive back against the held sources, and rechecks the
source and alias identities. Success is exit 0 plus a 128-byte
`HIAEFW01` response: status zero; total/audit/marker/basename byte counts;
inspection status and marker kind; memfd dev/inode; audit dev/inode; marker
dev/inode; seal mask; reserved zero. On any error, discard the output as an
archive even if fd 4 contains bytes or is already sealed. A successful memfd
is immutable, not persistent: the caller must validate the receipt and
archive privately to durable storage before ending its ownership.

## Publish the sealed evidence to durable storage

Build **`hia-audit-persist`** using `--persist` with the author and packager
and compile `jobs_audit_persist.hepta`. This is the native successor to the
manual copy from the export memfd. It reads the exporter's exact successful
128-byte `HIAEFW01` response followed by EOF, and reads the same sealed
archive on inherited fd 4. It checks the archive's inode, owner, extent,
seals, and header against the receipt before opening any output. The
receipt and memfd must come from the trusted exporter; they are not a
signature for arbitrary input constructed by the caller.

Lend a dedicated ordinary `0700` custody directory on fd 3, not the original
audit directory. The publisher opens its own description of the directory
and takes a nonblocking exclusive lock, so duplicated inherited fds do not
bypass serialization. Use one directory per archive and keep out writers
that do not honor this lock.

The publisher creates `.archive.hiaeva.pending` exclusively, or resumes an
existing private single-link staging inode only after comparing its entire
prefix to the immutable archive. It verifies the complete staged bytes and
syncs the file, publishes `archive.hiaeva` with Linux `RENAME_NOREPLACE`, and
syncs the directory before reporting success. No overwrite or unsafe fallback
is used on filesystems without these operations. An existing final file is
accepted only when it is private, byte-identical, and unaccompanied by a
pending name; it is opened read-only and both the file and directory are
synced again. The publisher never unlinks files or writes to a published
archive by name.

The 128-byte response begins with `HIAEPW01`. Status **0** (exit 0) is followed
by six little-endian u64 words: extent, archive dev/inode, reused-final flag
(0 or 1), custody directory dev/inode, and then eight reserved zero words.
Status **2** (exit 2) means refusal; a partial or complete staging file may
remain. Status **4** (exit 3) means final publication or its durability could
not be confirmed. Both errors zero all detail words. A mechanical failure
or process interruption may give no response. Do not treat a visible file as
a receipt: retry with the same sealed archive and success receipt or retain
the unclaimed materials for review. Nothing here resolves or replays the
original active intent.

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
