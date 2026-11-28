# Private native JobRecord reader

The HIA reader implements the existing durable JobRecord read sequence with a
4 MiB raw JSON limit. It uses the already qualified process_record HIA parser
for the original 17-field schema, including the exact u128 creation time.
The accompanying HIA emitter produces a fixed Linux x86-64 syscall bridge.

This is a component interface. The public process router, submit/dispatch/
outcome transition owner, remote job role admission and nine public process
operations still require their own integration and qualification.

## Request and response

All integers below are little-endian u64.

| Frame | Fixed fields | Payload |
| --- | --- | --- |
| HPJRIQ01 | Magic, version 1, ID byte length, reserved zero | 1–128 ASCII bytes from letters, digits, dot, underscore, hyphen and @ |
| HPJRIR01 | Magic, diagnostic, errno, JSON byte length | Exact compact typed JobRecord JSON on success |

The reader constructs the relative filename by appending ".json" to the
captured ID. There is no public pathname, descriptor or process identifier.
The caller supplies a private, already held directory capability to the
mechanical bridge.

The reader requires 8,396,864 workspace bytes. Its existing HGRWS002 response
requests workspace or output growth without replaying completed effects.
Output is published only after the file is closed. A resumed request must
match the entire captured original request.

## Read sequence

The HIA owner performs path stat, open, descriptor stat, bounded reads,
final descriptor stat, final path stat, exact typed parsing, ID comparison,
close and response delivery. It checks the regular-file shape, link count,
effective owner, initial pathname/descriptor identity and complete terminal
metadata. Reads use chunks of at most 65,536 bytes and retain one extra byte
to reject input larger than 4 MiB. EINTR repeats only the interrupted read.
The parser child is exactly HPRJRQ01 mode 1, type 111; another parser cannot
be substituted through a public slot.

At workspace offset 256, HPJRFA01 contains twelve u64 words:

| Word | Meaning |
| --- | --- |
| 0 | HPJRFA01 magic |
| 1 | Monotonic effect sequence |
| 2 | Effect kind |
| 3 | Private descriptor slot |
| 4–7 | Workspace span, count, argument and capacity |
| 8–10 | Acknowledged sequence, result and errno |
| 11 | Reserved zero |

The pending return is 0xfffffff0. Effect kinds are 1 path stat, 2 open,
3 descriptor stat, 4 read, 5 close and 100 the exact HIA parser child.
The initial eight words are retained by the HIA owner and must remain equal
when the completion is accepted.

## Descriptor bridge

| Entry | Flat offset | Private signature |
| --- | ---: | --- |
| create | 0 | (workspace, capacity, held_directory_fd) → context or negative errno |
| step | 325 | (context) → 0 acknowledged, 1 exact parser child, or negative error |
| child_ack | 1589 | (context, result, errno) → one completion acknowledgement |
| destroy | 1751 | (context) → close owned descriptors and release; a pending child must finish first |

The bridge duplicates the supplied directory descriptor with close-on-exec,
opens only the HIA-supplied relative name with fixed read-only/no-follow/
close-on-exec/nonblocking flags, and owns one read descriptor. It implements
the closed syscall effects; filename policy, metadata admission, extent,
parser choice and completion order remain in HIA.

The source assembly is an independent mechanical reference. Installed
construction uses process_job_read_descriptor_packer.hepta. Its exact
24-byte HPJREP01 request (version 1, reserved zero) produces a 64-byte
HPJREK01 header plus the 1,905-byte bridge. No installed assembler is
required. The composition records bind the complete reference source,
emitted bytes, exported offsets and original parser source.

## Actual component evidence

docs/evidence/process-job-read/20261128-2ac5 preserves the complete native
inputs, outputs, manifests, source captures and controls. The HIA reader
with an explicit Python syscall driver passed 21 methods / 207 calls.
The subsequent HIA-emitted descriptor bridge passed the same 21 methods /
207 calls in 8.026370284846053 seconds and 27 emitter refusal controls.
The latter run performed actual native file effects; the Python syscall
driver result remains a separate development scope.

Controls include all three launch states, original defaults and unknown
fields, malformed and duplicate fields, missing/directory/corrupt records,
ID mismatch, exact 4 MiB and over-limit input, long IDs, malformed request
frames, output growth without effect replay and close-once behavior.
All actual source files and sealed code remained equal at termination.
The original failed author attempt is retained separately.

These results retain DEVELOPMENT scope and public_process_qualified=false.
They do not transfer the Hepta acb cold qualification to the independent
Runtime d3e2/bfd compiler dependency.
