# Native process observation and cancellation payloads

`process_native_job_payload.hepta` constructs the existing `HIAJOBQ1` read and
status payloads and the existing `HIAJCQ02` cancellation payload. The emitted
HIA owns field validation, integer bounds, exact payload layout and capacity
negotiation. It performs no filesystem, process, network or publication effect.

The complete original payload functions are retained as a qualification
reference from `src/mcp/runtime/native_jobs.rs` (SHA256
`7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56`). The
reference constructor copies those function bodies without changes and uses
declared artifact fixtures. It is test support, never a Runtime owner.

## Required caller ownership

The private gateway must first admit the complete installed five-role native
profile and its sealed artifact identities, recover the original local
JobRecord, bind its exact host and identity, and preserve the original audit
ordering. A public argument cannot select an installed image, registry record,
entry path or role merely by supplying an equal string or digest. Cancellation
intent must be durable before the effect owner is invoked. The payload maker
does not provide those permissions or perform those steps.

The existing observation pool additionally checks its original combined
command plus 96-byte entry header plus payload limit of 65,536 bytes, excluding
the separately shared image. The outer `HIAJEX01` entry frame and image selection
belong to the gateway. The maker's private payload acceptance does not override
that pool boundary.

## Private input

The entry is `f0(readbuf input, mutbuf output, mutbuf workspace) -> u32`.
All words below are unsigned 64-bit little-endian values. The input ends
exactly after the stated fields and helper images.

| Offset | Field |
|---:|---|
| 0 | Eight ASCII bytes `HPNJFQ01`. |
| 8 | Operation: 1 read, 2 immediate status, 3 cancellation. |
| 16, 24, 32, 40 | Byte lengths of job directory, job ID, unit and request digest. |
| 48, 56, 64 | Read: stdout offset, stderr offset and limit. Status: wait seconds, six-fact mask and zero. Cancellation: grace seconds and two zero words. |
| 72, 80 | Cancellation authority and receipt-writer image lengths; zero for observation. |
| 88 | Zero. |
| 96..160 | Cancellation authority image SHA256 as 64 lowercase hexadecimal ASCII bytes; all zero for observation. |
| 160..224 | Cancellation receipt-writer SHA256 in the same format; all zero for observation. |
| 224 onward | Four binding strings in header order, then authority image and receipt-writer image. |

Each binding string must be nonempty, valid UTF-8 and free of NUL. Their total
extent is at most 65,456 bytes, preserving the original 65,536 minus 80-byte
control limit. Read offsets and limit retain the complete u64 domain.

Status requires wait seconds zero and the complete six-fact mask 63. It emits
the original immediate snapshot tuple: mode 1, offsets zero, limit 16,384 and
flags 63. Waiting remains with the existing HIA poll owner.

Cancellation accepts each helper at its original 64 through 1,048,576 byte
extent. Grace seconds must multiply by 1,000,000,000 without u64 overflow.
The complete resulting cancellation payload, including its 80-byte header,
bindings, two raw 32-byte digests and both images, must be at most 2,162,688
bytes. The component converts the supplied digest spelling to raw bytes; the
caller still owns the complete sealed image-to-profile admission.

The maker checks all input constraints before writing any output. It also
rejects extra bytes, unknown operations, nonzero reserved fields, overlong
UTF-8, surrogate code points and values above U+10FFFF. It never modifies the
input or workspace.

## Output and capacity

The response header is 48 bytes:

| Offset | Field |
|---:|---|
| 0 | Eight ASCII bytes `HPNJFR01`. |
| 8 | Status: 0 complete, 3 larger output needed. |
| 16 | Complete native payload length, or zero for growth. |
| 24 | Needed complete output capacity for growth, otherwise zero. |
| 32, 40 | Zero. |
| 48 onward | The complete unchanged native owner payload on success. |

A complete or growth response returns 48. On growth, only the response header
is written. On success, bytes after the exact payload remain unchanged.
An output shorter than 48 bytes returns `0xfffffffe` without writes.
Malformed input returns `0xffffffff` without writes when the header fits.
The caller may allocate the stated larger output and reissue the same pure
request; this cannot replay a process effect because the maker has none.

## Construction and qualification

`authoring/public_process_durable_v1/author_native_job_payload.py` imports the
exact existing HIA load/store function closure from `process_params.hepta`
and lowers `native_job_payload.pseudo`. It retains the original 128-function,
1,536-block and 8,192-operation module limits.

`build_original_transport_reference.py` binds the complete original Rust
source, copies the original helper and payload functions unchanged, and builds
an isolated reference with the versions in the repository's Cargo lockfile.
`qualify_native_job_payload.py` captures complete native calls before opening
the reference results. It verifies full captured bytes, original semantics,
large u64 offsets, status facts, UTF-8, helper and payload limits, output growth
and canaries.

The ordinary Hepta selfhost observer has a fixed 1 MiB input limit; it does not
admit the complete cancellation domain. The separate original Runtime
`NativeBuild` / `NativeModule` standard profile admits 8 MiB inputs and outputs
and retains its real pinned compiler identity. The qualifier selects these as
two explicit transports. It never changes the observer limit, substitutes a
compiler identity, or represents a development fixed point as a current-source
cold qualification.

Neither this pure component nor the separate fourteen-name frontend extension
registers or qualifies a public process or durable-request effect route.
