# Binary upload receipt policy

The filesystem body calls a fixed pure HIA receipt actor. The actor uses the
retained Python bytes decoder and the new receipt value policy, which imports
the original JSON parser, equality, update and serializer functions exactly.
The body supplies bytes it actually read, and fingerprints from the actual
native fingerprint owner. No host-language JSON implementation is a dependency.

## Body request: HBURQ001

The start header is 160 bytes, twenty little-endian u64 words:

| Byte offset | Field |
| --- | --- |
| 0 | `HBURQ001` |
| 8 | command 1 |
| 16 | sequence 0 |
| 24 | policy operation 1–10 |
| 32 | upload action: chunk 1, commit 2, abort 3 |
| 40 | metadata file present, Boolean |
| 48 | basename UTF-8 byte length |
| 56 | requested expected_version UTF-8 byte length |
| 64 | requested SHA256 UTF-8 byte length; ASCII at commit fingerprint positions |
| 72 | complete raw metadata byte length |
| 80 | complete fingerprint JSON byte length |
| 88 | requested total size, u64 |
| 96 | requested expected_version present, Boolean |
| 104 | actual call-site parse recursion budget |
| 112 | actual call-site JSON encoding recursion budget |
| 120 | actual call-site Python comparison recursion budget |
| 128–144 | three zero words |
| 152 | combined trailing byte length |

Payload order is basename, requested version, SHA256, metadata, fingerprint.
Missing metadata has zero extent and becomes the Python value None. A present
metadata file may have zero bytes, which must reach the original decode error.
Missing version has zero extent; Some(empty) remains distinct. The actor converts
ASCII SHA256 letters to lowercase at the commit positions, as the original commit body does. Unused SHA or version fields do not acquire new semantic restrictions. It does
not validate base64, perform a destination-version check or open a file.

The body enforces the original metadata read limit of 16,384 bytes before
invoking this actor. Operations 1–7 and 9 refuse a larger private metadata
extent. Operation 10 has the same disk-receipt bound. Operation 8 additionally accepts up to 1 MiB of internally derived
publishing metadata returned by operation 7 and actually saved in this same
request. This preserves the original distinction between bounded disk reads
and JSON serialization, which can expand Unicode receipt bytes. It does not
increase the disk read limit or admit a larger receipt on a later request.
The body retains the complete last saved JSON for operation 8, including the
size and SHA fields that operation 7 added, instead of reusing initial bytes.
Name/version/SHA inputs must be complete UTF-8. The fingerprint input is a
complete actual native fingerprint object, or empty when unused. It must not
be reconstructed from a summary or cached cross-request result.

Resumes, child selectors, output growth and work growth use the 96-byte
`HBUJQ001` and 64-byte `HBUJR001` protocol in JSON_ABI.md. The receipt actor uses
fixed child 1 (original bytes decoder) and child 3 (receipt value policy).
Child 3 receives `HBURV001`, with the original JSON-value 64-byte field layout:
operation, receipt code-point count, context code-point count, parse/encode/
comparison budgets, total UTF-32LE extent. The actor constructs the context;
it is not a public authority or a caller-supplied semantic result.

Operation 1 with absent metadata completes directly. When a requested name is
longer than 65,536 UTF-8 bytes, operation 1 uses an internal None sentinel in
the context name field. No string decoded from an admitted 16,384-byte receipt
can equal this requested name: even all one-byte decoded scalar values expand
to at most four UTF-8 bytes each. The value child still performs the original
strict `receipt['name']` access first, preserving its KeyError/TypeError, and
then returns the original binding mismatch. The sentinel is accepted only for
operation 1 and does not become a public value or an alternate name.

Operation 9 serializes its fixed two-field aborted receipt directly in HIA.
Its UTF-8 scalar decoder and Python ensure_ascii quoting preserve every Unicode
scalar, special escape, lowercase hex digit, surrogate pair, key order and
space. It does not construct an unnecessary JSON parse tree for the requested
name. The public transport admits complete lines of at most 16,777,216 bytes;
an allowed DEL character occupies one input byte and six JSON output bytes.
An aborted receipt may therefore exceed 64 MiB. There is no one-MiB or six-MiB
name restriction. The internal child response must support 128 MiB and honor
the exact output-growth request. The metadata owner writes this complete
result; the body returns the original small abort result without caching the
large receipt for a later operation. A later independent call still enforces
the original 16-KiB disk limit. The actual standalone original and HIA boundary
gate includes an 11-MiB DEL name and the complete valid Unicode scalar domain.

## Final receipt result: HBURR001

The final actor payload is a complete `HBURR001` frame: magic, status, decision,
payload type, three zero words, payload extent. Status 0 is success and 1 is a
complete original class-prefixed UTF-8 diagnostic. Payload types are 0 none,
1 diagnostic, 2 exact ASCII Python sorted JSON, and 3 complete `HPYJSR01` typed
value. A byte-decoding exception is normalized to status 1 with its full original
diagnostic. The actual result extent is 64 plus the payload length.

| Operation | Required body position | Successful decision / payload |
| --- | --- | --- |
| 1 | immediately after bounded metadata read | 0 continue; 2 abort already committed |
| 2 | chunk: after strict base64 decode and destination `expected` check | 3 newly created staging metadata JSON; 4 existing staging receipt accepted |
| 3 | commit: after caller fingerprint syntax validation | 5 new commit; 6 publishing replay; 7 committed replay |
| 4 | new commit: after staging fingerprint matches | 8 exact typed `expected_version` value |
| 5 | new commit: after actual staging fingerprint | 0 size and hash match |
| 6 | replay: after actual destination fingerprint | 6 publishing replay verified; 7 committed replay and exact version verified |
| 7 | after actual destination expected-version check | 9 exact updated publishing metadata JSON |
| 8 | after actual publish and destination fingerprint, or verified replay | 9 exact updated committed metadata JSON |
| 9 | abort: after permitted staging unlink | 9 exact new aborted metadata JSON |
| 10 | chunk: after strict decode and actual expected-version check | 3 new staging receipt required, without encoding; 4 existing staging accepted |

Every non-abort action must complete operation 1 first. Its target-name binding
and aborted-state checks precede decoding and fingerprinting. Operation 3 must
precede replay fingerprinting. Operation 4 preserves the original strict
subscript error before the body's destination `expected` operation. The body
must save the bytes from operation 7 durably before publication, and the bytes
from operation 8 after actual publication/fingerprint. A failed save or uncertain
publication remains an actual failure; the policy never claims an effect.

For operation 4, a non-string or non-ASCII version value can never equal the
original ASCII version. The body must still perform `current()` in the original
order before returning the destination-version error. It must not replace this
with an earlier type rejection. Typed string values preserve empty strings,
unpaired surrogates and all Unicode code points in their original UTF-32LE form.

Operations 2, 7, 8 and 9 perform actual JSON encoding. The filesystem body
defers their complete immutable HBURQ001 requests to the metadata file owner.
That owner obtains its UUID and opens and validates the exclusive private temp
before invoking its fixed receipt child. This preserves the original json_save
encoding position and close/unlink error precedence. For chunk preparation the
body uses operation 10, checks a nonzero first offset before opening a temp,
then submits operation 2 only if decision 3 requires new staging metadata.
The metadata owner returns the complete bytes it actually wrote after durable
save, and the body uses those bytes for subsequent receipt operations.

Metadata child 5 receives a complete generic HBUJQ001 operation-1 request while
the read descriptor is still open. Child 6 receives the deferred HBURQ001 save
request after exclusive private temp creation. Both return a complete terminal
HBUJR001 frame, including the inner HPYJSR01/HPYDER01 or HBURR001 envelope. Their
metadata resume return word is the full returned frame length, not the HIA
entry's continuation return of 64. The metadata HIA owner unwraps these frames,
retains the complete error through close/unlink, and performs the original
outer FileNotFoundError handling only after read cleanup.

The receipt value child requires at least 16,480 + 72 times the combined
UTF-32 code-point count in workspace. The bound includes malformed unclosed
containers that allocate one 64-byte node per code point. The original 40-byte
formula is insufficient for this admitted input shape. The actual parse budget
9997 is bound by standalone unchanged CPython 3.12.3 upload processes, including
all nearby malformed-container and exception-construction transitions; encoding
and comparison retain 9997 and 9998 for the admitted complete-value domain.

Filesystem cleanup, interrupted writes, fsync, private-file validation, close
error precedence, locking, metadata-preserving publication, shared entropy,
audit, transport and public routing remain the filesystem body's obligations.

This interface is an implementation contract. Execution and original-reference
qualification are recorded separately and must pass before installation.
