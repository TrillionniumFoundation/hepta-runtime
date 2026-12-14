# Upload JSON composition

This private, pure HIA actor composes the frozen Python byte decoder and JSON
value owner. It performs no filesystem operation. Its caller retains raw receipt
bytes and supplies the call-site parse, encode and comparison budgets explicitly.
The complete Python results and exceptions remain inside their original frames.

## Request

`HBUJQ001` is a 96-byte header containing twelve little-endian u64 words:
magic, command, sequence, JSON operation, primary byte length, auxiliary byte
length, parse budget, encode budget, comparison budget, zero, zero, payload
length. Command 1 starts a new request with sequence zero. The payload is the
primary bytes followed by the auxiliary bytes. Each byte sequence is at most
6,291,456 bytes. Operations 1–6 are the original `HPYJSQ01` operations. Operations
1 and 3 have no auxiliary input; 2 and 6 use the fixed ASCII lookup key; 4 and 5
use a complete auxiliary JSON document. Each byte span uses the actual retained
Python byte decoder, including BOM and UTF-16/32 detection. Budgets are 1–20,000;
comparison is nonzero only for operation 5.

Command 2 delivers an actual child result. Sequence is the exact outstanding
sequence; word 3 is the actual child return. Words 4–10 are zero. The payload is
the complete child publication, with its exact byte extent in word 11. Identical
redelivery is accepted for output growth and completed-response retry; a changed
return, extent or byte is refused. A new start while a request is pending is
refused. A caller must provide separate live workspaces for concurrent requests.

## Response

`HBUJR001` is a 64-byte header: magic, kind, sequence, child selector, required
capacity, zero, zero, payload byte length, followed by the complete payload.
The native return is always 64 for an admitted publication. Kind 2 requests a
fixed child invocation: selector 1 is `python_json_bytes`, selector 2 is
`python_json_value`. Kind 0 is the final result: either the complete original
`HPYJSR01` result or a complete `HPYDER01` UnicodeDecodeError. A decoder error in
the primary prevents decoding the auxiliary. A decoder error in the auxiliary
prevents the JSON value call.

Kind 4 requests workspace growth; kind 5 requests output growth. The required
capacity is word 4. Growth must preserve every old workspace byte and zero the
extension. No child request is committed until the whole output fits. Output
tails beyond a published header and payload remain unchanged. Invalid framing
returns `0xffffffff`; output capacity below 64 returns `0xfffffffe`.

The raw byte decoder retains source
`f21190231ca5ae4c2e466f39b4cfae049acba4416fc813e485ce88028e25cd09`.
The JSON value source and actual build are independently bound by their final
handoff before composition. Existing private component qualification is not a
qualification of this new actor, its production budgets or the upload body.

## Receipt policy boundary

The upload body owns the directory and lock, reads at most 16,385 metadata bytes,
checks the original 16,384-byte bound, and gives these immutable bytes to the
receipt policy. The policy uses this actor for strict item access, `dict.get`,
Python equality and exact sorted JSON serialization. It returns complete
original diagnostics or a decision and metadata bytes. It never opens, closes,
renames or publishes a file. The following original order is required:

1. Parse metadata, then perform truth-dependent target-name binding.
2. Abort checks committed and publishing states before unlink/save.
3. Other actions check aborted state before decoding or fingerprinting.
4. Chunk decoding and the original destination-version check precede receipt
   creation, expected-version equality and staging-state checks.
5. Commit replay parameter checks precede destination fingerprinting; the stored
   result version is accessed only for a committed receipt after size/hash match.
6. A new commit fingerprints staging bytes before reading expected_version;
   publishing metadata is saved before publication, and committed metadata after
   fingerprinting the actual destination.

This document fixes the JSON actor interface. The separate receipt operation
header will be added with its implementation; callers must not infer its layout.
