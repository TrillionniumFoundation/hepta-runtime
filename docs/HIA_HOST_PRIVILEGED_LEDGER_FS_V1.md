# HIA privileged ledger filesystem

This component implements the filesystem effects of the unchanged
src/mcp/runtime/privileged_ledger.rs read_record, write_record and ledger_dir.
Its production decisions and result text are HIA. The fixed assembly carrier
dispatches bounded pathname spans and opaque file handles to Linux syscalls.
It adds rename as effect 23 to the entire retained audit carrier; the normal
author proves the complete inverse of this addition and symbol relocation.

## Scope and caller obligations

The caller supplies its already installed canonical absolute state path,
the lowercase 64-byte SHA-256 identity, and, for publication, bytes serialized
from the typed ledger Record by the separately qualified HIA policy. Reading
returns bounded raw file bytes. The raw Record JSON decoder, the original
256 admission mutex shards, a permit held through remote execution, and the
public Host controller are separate obligations. This component does not
claim these obligations or whole native stack closure.

The state path is a Unix byte path; embedded NUL, relative paths, repeated
slashes and a trailing slash other than root are rejected. The installed
canonical path precondition excludes dot components. Filesystem changes
after installation remain subject to the original per-operation checks.

## Private request and response

HPLFQ001 is a 96-byte header of twelve little-endian u64 words.

| Offset | Meaning |
| --- | --- |
| 0 | HPLFQ001 |
| 8 | Version 1 |
| 16 | Operation 1: read; 2: publish |
| 24 | State path byte length |
| 32 | Identity length, exactly 64 |
| 40 | Record byte length, zero for read |
| 48 through 88 | Zero |

The payload concatenates the state path, identity and record bytes. The
existing batch-plan.v1 transport bounds remain unchanged. Publication
enforces the original 3 MiB serialized Record limit after ensuring the
directory, preserving the original side-effect order.

HPLFR001 has a 64-byte header: magic, version 1, result kind, payload length,
and four zero words. Kind 0 contains the complete raw file; 1 means absent;
2 means publication completed; 3 contains the full original error text.
The return value is the complete header and payload extent.

## Filesystem behavior

Missing parent directories are created with the original recursive 0700
mode. Existing directories retain their modes. The final privileged-actions
directory must be a real directory and have no group/other permission bits.
The original does not require its owner UID to match the current UID; this
component adds no such restriction.

Reading performs no-follow metadata inspection, permits only a regular file,
opens with O_NOFOLLOW, checks the opened descriptor and its 3 MiB metadata
bound, and bounds the actual read to 3 MiB plus one. Original hard links are
permitted. The descriptor is closed on successful and failing paths.

Publication creates identity.json.tmp with O_EXCL and mode 0600, writes all
bytes, fsyncs the file, closes it, renames it to identity.json, then opens and
fsyncs the parent directory. An existing temporary file, symlink, directory
or FIFO is never reused or overwritten. Partial writes and failed syncs
preserve exactly the files that the original leaves. A directory fsync
failure after rename returns an error even though the new record exists.

Open, read, write and fsync retain their original EINTR retry behavior.
Rename errors, including EINTR, remain terminal. The unchanged HIA errno
child already supplies the complete Rust io::Error text. Rust Path display
uses the entire previously qualified lossy UTF-8 implementation.

## Lifecycle and growth

The private workspace retains a strictly increasing effect sequence at
offset 16. HJAUA001 actions occupy 128 bytes at offset 256; each completed
effect must acknowledge the same sequence. Growth returns 0xffffffef for
workspace, required bytes at offset 208, or 0xffffffee for output, required
bytes at offset 216. A completed result waits in phase 999 until output
capacity is available; capacity growth does not repeat filesystem effects.

The carrier exposes host_ledger_fs_create, invoke, output, release and
destroy. Creation accepts the five fixed HIA entries for this filesystem
owner, canonicalization, SHA, namespace and errno, plus the retained secure
flag. A borrowed output prevents reentry and destruction until release.
No Python or Rust logic is called from these production entrypoints.

## Verification

The whole 8,075-byte original Rust file is retained unchanged in the
qualification observer. Observation functions are appended; original
filesystem functions, Record deserialization and serialization remain intact.
Dependencies are unchanged versions from the original Cargo.lock.

The full physical comparison has 93 cases, including real directory and
file permissions, missing parents, non-UTF-8 paths, symlinks, hard links,
directories, FIFOs, sockets, all original temporary-file leftovers, record
sizes of 3 MiB minus one/exactly/plus one, actual process-local file-size
limits producing partial writes, and paired original strace/native-carrier
write/fsync/rename errors for EINTR, EIO and ENOSPC.

Every case retains complete request, result, output buffer, workspace and
before/after filesystem observations. File contents, type, permission mode,
owner/group and hard-link counts are compared. Clock timestamps and inode
numbers are excluded because the two implementations run in separately
recreated instances of the same private path.

A further 272 malformed requests and 14 capacity/acknowledgement controls
retain full mutable buffers. Actual borrowed-result reentry/destruction
controls pass, and the process file-descriptor count remains 5 before/after.
The entire previous 165 audit cases pass under all five original kernel
profiles through the new carrier with test-only original symbol aliases.

The ordinary HIA author and the carrier author must reproduce all generated
files byte for byte. Compilation uses the unchanged d3 compiler and its
original function, block, operation and argument limits.
