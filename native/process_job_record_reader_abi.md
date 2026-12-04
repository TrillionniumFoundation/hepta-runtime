# Descriptor-relative JobRecord reader

`process_job_record_reader.hepta` retains the complete original JobRecord read
checks. `process_record.hepta` remains the complete, unchanged 17-field decoder.
The Linux syscall adapter is
`authoring/public_process_durable_v1/job_record_reader_syscalls.S`.

The owner is a private component. Its caller must already own the registry
directory authority, namespace fence, read exclusion, admitted configuration and
public request. The standalone executable accepts an explicit fixture directory;
that argument does not establish installed Runtime authority.

## Borrowed-buffer request

The input begins with four little-endian 64-bit words: `HPJRRQ01`, identity byte
length, zero and zero. It is followed by exactly 1–128 ASCII identity bytes from
the original `valid_name` domain: letters, digits, `.`, `_`, `-` and `@`.

Workspace is initially zero. The original history profile provides 128 MiB input,
128 MiB output and 256 MiB workspace. The owner needs at least 142,606,336 bytes of
workspace; its child decoder receives a distinct workspace. No compiler capacity
or original 4 MiB raw-record limit is changed.

The 96-byte action record at workspace offset 256 contains `HPJRAC01`, sequence,
kind, offset, count, argument, acknowledgement sequence, result, effective UID,
zero, zero and zero. The first six words are retained separately and verified
when an action resumes. The mechanical adapter must execute only the requested
action, acknowledge that exact sequence and preserve the retained request.

| Kind | Actual operation |
| --- | --- |
| 1 | `newfstatat` without following the named entry |
| 2 | `openat` with original `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` |
| 3 | Descriptor metadata and effective UID |
| 4 | Bounded `read`, retrying original `EINTR` behavior |
| 5 | Descriptor metadata after reading |
| 6 | Named-entry metadata after reading |
| 7 | Complete unchanged HIA JobRecord decoding |
| 8 | Close the owned descriptor exactly once |

The complete opened/after/named stamp compares device, inode, mode, UID, link
count, length, modification seconds/nanoseconds and change seconds/nanoseconds.
Atime remains excluded exactly as in the original reader. The record must be a
single-link regular file owned by the effective UID and its decoded identity
must equal the requested filename identity.

`0xfffffff0` means an action is pending. A successful terminal return is the
complete `HPRJRA01` arena length. Failure diagnostics occupy `0xffffff01` through
`0xffffff0a`; malformed input and output capacity use `0xffffffff` and
`0xfffffffe`. Output remains untouched until decoding, identity comparison and
descriptor close complete. Close errors are ignored as by the original Rust
file destructor.

## Construction and evidence scope

`author_job_record_reader.py` binds the complete original reader, identity
predicate, original HIA decoder and scalar-function imports. Its output preserves
the original source-author budgets. `build_job_record_reader.py` admits both
native manifests before binding the exact images to the fixed syscall adapter;
the ELF has no interpreter, dynamic dependency or writable executable segment.

`qualify_job_record_reader.py` is the separate 344-case descriptor/corpus suite.
Its first durable job is still launch-unknown; that suite is **not qualified** and
has not been replayed under another key. Its original source, input corpus and
both executable identities remain frozen.

`qualify_job_record_reader_races_independent.py` independently verifies every
physical source/build/image/reference input before its 11 actual filesystem
race controls. It pauses only its own child processes at observed syscalls and
changes only its own fixture entries. It does not alter registers, code or
syscall results. Nine real changes are refused; the unchanged and atime-only
controls remain accepted. All native captures are closed and read back before
the unchanged original Rust reader is executed. These results do not substitute
for the unresolved 344-case suite or qualify a public process route.
