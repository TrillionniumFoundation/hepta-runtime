# Upload metadata file owner: HIA continuation and fixed Linux boundary

This is the development contract between the upload body owner and the independent metadata file owner. It is not qualification evidence. The original authority is `binary_file.py` at d3d75c30719db966b004756f610007a7c723729e, with the exact CPython 3.12.3 file wrappers used by its `json_read` and `json_save`. JSON interpretation and serialization belong to the separately qualified receipt graph. This owner receives or returns raw bytes and owns their actual file lifecycle.

## Native callable

Use `binary_upload_meta_create(callback, opaque, process_orphan_pool, entropy_context)`, `binary_upload_meta_invoke_at(context, parent_fd, input, input_len)`, `binary_upload_meta_output(context)`, `binary_upload_meta_output_length(context)`, `binary_upload_meta_release(context)` and `binary_upload_meta_destroy(context)`. The create/release/lease/callback conventions are those of the retained `binary_write_body` callable. The parent directory is borrowed. The metadata owner neither duplicates nor closes it. Contexts retain the actual creator PID. The process orphan pool and serialized entropy context are borrowed process-wide capabilities, exactly as in the retained writer.

The public callable requires packet word 32 to be zero, copies the request privately, and injects only the actual parent register. The application cannot authorize a file descriptor by supplying its integer in a packet. Output remains leased until release. Callback observation cannot substitute results or mutate input/work/output. Normal HIA completion consumes every locally owned descriptor through its original cleanup before release/destroy. Destroy preserves the retained callable contract: it unmaps only after ownership is resolved; an unresolved token following a private fault returns busy and requires actual helper-process teardown. It does not silently close an orphan, close the borrowed parent, or destroy either shared capability.

## HIA entry and request

The usual `f0(readbuf, output:mutbuf, work:mutbuf) -> u32` signature applies. Invalid input returns 0xffffffff. Output shorter than 64 bytes returns 0xfffffffe. Normal continuation/terminal return is 64. All words are little-endian u64.

`HBUMQ001` is 96 bytes:

| Offset | Start command 1 |
| --- | --- |
| 0 | HBUMQ001 |
| 8 | command 1 |
| 16 | zero sequence |
| 24 | operation: 1 read, 2 save |
| 32 | trusted borrowed parent, 0..INT_MAX; native caller supplies zero |
| 40 | metadata basename byte length |
| 48 | raw JSON byte length; zero for read |
| 56, 64, 72, 80 | zero |
| 88 | complete payload length |

Payload is metadata basename followed by raw JSON bytes. The body supplies exactly `.hepta-upload-` + 64 lowercase hexadecimal SHA256 bytes + `.json` (83 bytes). The metadata name is the same trusted, derived name throughout the call. Save accepts at most 1 MiB of derived JSON; this is an internal capacity boundary, not the 16 KiB on-disk read limit. A read executes the complete original binary file wrapper and requests 16,385 logical bytes, rejects a logical result longer than 16,384, and returns the raw bytes without JSON parsing. Missing FileNotFoundError has its original full try-scope behavior; present empty bytes remain present and reach the JSON decoder.

Resume command 2 has the last outstanding sequence at 16, raw signed syscall return or actual child return at 24, zeros at 32..80, and the complete reply payload extent at 88. Negative syscall results in -4095..-1 have no payload. Exactly one request is outstanding. Identical accepted resume redelivery is allowed for growth and terminal delivery; changed sequence/return/payload is rejected. The actual work/output buffers must preserve all previous bytes when enlarged and zero the newly added tail.

## Response

`HBUMR001` is 64 bytes: magic, kind, sequence, operation/decision, a, b, c, payload length. Kind 1 requests a fixed kernel effect; kind 2 requests a fixed child. Kinds 4/5 request workspace/output growth, with required capacity at 32 and other nonmagic/kind words zero. No effect/child is committed until its entire request fits.

Terminal kind 0: read decision at 24 is 0 for absent or 1 for present; payload is the complete raw file prefix, empty for absent. Save decision is zero and has no payload. Terminal a/b/c are zero. Terminal kind 3: decision/a/b/c are zero and payload is one complete original structured error envelope (`HBRDS001`, `HMDSR001` or `HOSER001`), with its original literal/errno/filename data. The caller retains the complete structured error until the original outer cleanup has finished; later cleanup errors may override it.

## Fixed effects

The packet uses word 24 as effect number, word 32 as actual owned descriptor when applicable, word 40 as count/whence when applicable, word 48 zero, and complete payload at 64. Descriptor integers are checked against the real live registry, current role and creator. An effect performs one kernel syscall; HIA owns retries, validation, policy and cleanup ordering.

| Effect | Fixed operation and arguments |
| --- | --- |
| 1 | `openat(parent, exact metadata name, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, 0600)`; exact name plus NUL is payload; flags 657408 |
| 2 | one `fstat` of an actually owned metadata/temp FD; success returns all 144 Linux x86-64 stat bytes |
| 3 | one `close`; consume registry ownership even when close returns error, as with original FileIO ownership |
| 4 | append the actually owned FD to the unchanged process orphan pool, retiring its local ownership only after ACK 0 |
| 5 | `geteuid`; no caller-selected argument |
| 7 | `openat(parent, exact generated .hepta-meta- UUID name, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, 0600)`; flags 657601 |
| 8 | one `lseek(owned read FD, 0, whence)`; word 40 is CUR=1 or END=2 if required by the original wrapper; no arbitrary offset |
| 9 | one `ioctl(owned read FD, TCGETS, scratch)` if requested by the original wrapper; return raw errno without policy |
| 11 | one `write(owned temp FD, complete payload, count)`; word 40 equals exact payload extent |
| 12 | one `fsync(owned temp FD)` |
| 13 | `unlinkat(parent, exact generated temp name, 0)` |
| 14 | one `read(owned metadata FD, bounded scratch, count)`; count is positive and at most 1 MiB, complete actual returned bytes become the resume payload |
| 15 | `renameat(parent, exact generated temp name, parent, exact metadata name)`; payload is both NUL-terminated names in that order |
| 16 | one `fsync` of the borrowed parent directory; no packet-supplied descriptor |

Unused effects 6 and 10 are rejected. No generic open, arbitrary path, descriptor duplication, arbitrary ioctl or seek is exposed. Generated temp names are `.hepta-meta-` plus the exact 32 lowercase hexadecimal UUID bytes obtained below. The mechanical boundary validates fixed names and descriptor provenance, and does not interpret the HIA policy phase.

## Fixed child

Child 4 is the existing qualified process-shared entropy owner, `HENTQ001`, start command 1/mode 2, returning complete `HENTR001` and one UUID4 hexadecimal string or original nested error. It uses the original shared availability/cache state; no fresh private entropy owner is substituted for a call. The native boundary copies the complete result before releasing its borrow. No child supplies fixture data or a host JSON parser.

## Required original behavior

Private regular-file validation uses original fstat/type/UID/link-count/mode checks and original error ordering. First-fstat failure before assignment transfers the actual FD to the unchanged process orphan pool. Failed private validation closes before raising, and that close may override the validation error. FileIO/BufferedReader initialization and read behavior follow the original CPython wrapper, including its actual fstat, seekability, buffering, read boundaries and error precedence; the 16,385-byte logical limit does not justify replacing the wrapper with one read syscall.

Save receives already serialized exact `json.dumps(..., sort_keys=True).encode()` bytes. It gets one UUID, opens and validates the private exclusive temp, executes original complete write and fsync, closes, renames, fsyncs the parent, then executes the original finally-unlink (suppressing only ENOENT). Cleanup scope begins at the same original point. Partial writes, EINTR and close/unlink failure precedence remain HIA policy. The borrowed parent's eventual close belongs to the upload parent owner and may override this child result.

The main upload body retains the entire op7 publishing JSON after successful save and feeds the same bytes to op8. It does not reopen the just-written sidecar or apply the 16,384-byte disk-read limit to these derived bytes. A later independent request does perform the original disk read and may reject that now oversized sidecar.

Qualification must compare the complete original helper/process effects and outputs, including private sidecar failures, empty/missing/oversized input, Unicode expansion, real partial reads/writes and kernel errors, cleanup overrides, descriptor zero, shared entropy/orphan lifetime and complete continuation/capacity journals. Until those gates execute, this document confers no public route or whole-stack qualification.
