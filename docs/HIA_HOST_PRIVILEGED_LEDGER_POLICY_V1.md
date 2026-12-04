# Privileged ledger decision and serialization owner

The native entry is the ordinary borrowed-byte HIA ABI. This component owns
the original admission decisions, exact hash inputs, and typed pending/observed
record serialization. The original is the complete
src/mcp/runtime/privileged_ledger.rs with SHA256
fe532a329ac12c12fcebcf89326dd24cc6a1e1fe168e397b1f955d76d4132300.

## Private input contract

HPDLQ001 has a 64-byte little-endian header: magic, version 1, JSON byte length,
operation, and four zero words. The exact payload is canonical upstream Value
JSON with the seven fields action, digest, host, key, payload, record, result.

The host/action/key fields are original strings. Payload and result preserve
the complete upstream Value. Existing record is null or the already typed
original seven-field Record serialized as Value. Raw file decoding, duplicate
field errors and unknown-field diagnostics are separate obligations; this
component must never receive an unvalidated raw record as a typed record.

| Operation | Required phase | Meaning |
| --- | --- | --- |
| 0 | Digest preparation, before record lookup | Validate original key and object payload; return original tuple and effect-binding JSON for SHA256. |
| 1 | After actual SHA and typed record lookup | Return pending record bytes, cached observed Value, or exact original semantic refusal. |
| 2 | Existing valid Entered permit held | Serialize the observed record or return the original 3 MiB maximum-size refusal. |

Operation 0 is digest preparation, not whole filesystem admission. Its result
does not authorize a remote effect. Operation 2 retains the Entered precondition
and does not repeat key/payload admission. For operations 1 and 2 digest must
be 64 lowercase hexadecimal bytes supplied by the actual SHA256 owner.

Key validation retains the original 1..256 UTF-8 bytes, Rust whitespace and
embedded-NUL rules. Payload must be an object. Existing record binds version,
host, action, idempotency_key and request_digest. An entered record remains
indeterminate and must not be replayed. Observed nonnull results can be reused;
an observed null record remains an invalid/incomplete terminal state under the
original Option<Value> read semantics.

## Response and growth

HPDLR001 has a 64-byte header: magic, status, first length, second length,
required extent, then three zeros. Exact payloads follow in first/second order.

| Status | Payload |
| --- | --- |
| 0 | Complete typed record bytes to publish durably |
| 1 | Complete original cached Value JSON |
| 2 | Complete original semantic error text |
| 3 | Original [host,key] tuple JSON, then complete domain/host/action/payload binding JSON |
| 4 | Workspace growth required; no payload; required is the full workspace extent |
| 5 | Output growth required; no payload; required is the full output extent |

Normal return is 64 and the header defines the complete response extent. The
output tail stays unchanged. Header capacity refusal is 0xfffffffe; invalid
private framing/types is 0xffffffff; invalid or noncanonical upstream JSON is
0xfffffffd. No semantic output is published on those refusals. Scratch can
change after JSON admission. Growth preserves the original immutable request.
Callers must reject native resource/fault returns rather than converting them
to successful admission.

Record bytes preserve the original Serialize field order and the exact
3,145,728-byte limit. The arena uses the complete upstream node count and
measures required storage; no short-key or small-node substitute is used.

The unchanged native/binary_codec.hepta provides actual SHA256 through
HRCODEC1 operations 3, 4, 5. State is 128 bytes, each update retains the original
1 MiB chunk bound, and final output is 32 bytes. Complete hash inputs can span
multiple chunks.

## Ordinary build and comparison

Run authoring/host_inspection/author_privileged_ledger_policy.py with explicit
runtime, pinned Hepta, and a new output directory. Build the authored HIA
through the normal NativeBuild path and unchanged compiler limits. The source
is 52 functions, 647 blocks, 3,552 operations.

The normal reference author appends observation code to the entire unchanged
original Rust module. Its actual admit, complete, read/write, SHA and lock-shard
functions run on new private filesystem cases. Dependency versions/checksums
are an unchanged subset of the original Cargo lock.

The complete comparison command is
tests/hia_native/host_privileged_ledger_policy_native.py, receiving explicit
runtime, manifest, sha-manifest, original binary and new output paths. The
qualified corpus contains 1,980 whole original semantic comparisons
(246 binding, 1,538 admission, 196 completion), 1,519 actual native SHA calls,
1,980 growth calls, 137 negative controls and 350 buffer controls: 5,966 native
calls in total. Fifteen wide cases include the exact 3 MiB record boundary,
8 MiB payload boundaries, a 16 MiB payload and a 134,217,696-byte host string.
Every complete output and mutable workspace is retained. SHA outputs match
both the original ledger and independent hashlib. Test transport corrections
were retained separately; production HIA bytes did not change.

This qualifies the decision/serialization component only. Actual native
filesystem publication, typed raw-file decoding, shard/permit lifetime,
cancellation and public Host route integration must also pass before activation
or removal of the original privileged ledger.
