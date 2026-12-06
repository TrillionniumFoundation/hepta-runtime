# Observation pool Specification owner

This component implements the complete original `Specification` deserialize
shape from `src/mcp/runtime/ssh_observation_profile.rs`. It accepts JSON objects
and positional sequences, preserves all eleven original required fields, and
uses HIA for field dispatch, values, lexical validation, numeric diagnostics,
Unicode Debug escaping and error positions. The declared original limit is
256 KiB. No Rust or Python parser is a production fallback.

The existing complete HIA Serde lexer, float_roundtrip/raw_value number owner,
UTF-8 parser and Rust 1.95 Debug table are imported from the fixed controller
manifest error composition. Imported function ASTs have exact inverse proofs.
The new author splits the constant display table into groups of eight entries
to respect the unchanged compiler's per-function Core node limit. The initial
single-function construction rejection remains in the external evidence.

## Private borrowed buffer ABI

The entry consumes three disjoint borrowed buffers: immutable input, mutable
output and private workspace. Observe the entire 64-bit returned register.
No buffer pointer is retained. Valid requests copy the complete JSON input
before parsing and reset the parser and field records on every invocation.

Request: `HPOSJQ01`, little-endian u64 version 1, little-endian u64 JSON byte
length, then exactly that many bytes. The JSON extent is at most 262144.
Malformed framing returns `0xffffffff` without writing output or workspace.
Capacity failure returns `0xfffffffe` without changing output. Before parsing,
both output capacity >= 64 and workspace capacity >= 2097152 + 2 * JSON bytes
+ 8 are required; failure of this initial check also leaves workspace unchanged.

Response: `HPOSJP01` followed by seven little-endian u64 words:

| Offset | Successful response | Error response |
| --- | --- | --- |
| 8 | 0 | 1 |
| 16 | field count 11 | Syntax 1, Eof 2, Data 3 |
| 24 | 0 | original line |
| 32 | 0 | original byte column |
| 40 | body byte length | diagnostic UTF-8 byte length |
| 48 | 0 | 0 |
| 56 | 0 | 0 |

An error body is the complete original Serde display text, including its line
and column suffix. A success body begins with eleven 32-byte records in the
original declaration order, then string payloads in the same order. Each
record has four u64 words: kind, offset relative to the response body, extent,
and boolean value. Kind 1 is String, kind 2 is bool, and kind 6 is PathBuf.
Boolean records have zero offset/extent and value 0 or 1. String/path records
have value zero and contiguous, nonoverlapping payloads; empty values still
refer to the current canonical payload cursor.

Field order:
`schema`, `allow_bounded_cached_authentication`, `ssh_config`,
`ssh_config_sha256`, `known_hosts`, `known_hosts_sha256`, `ssh_sha256`,
`false_sha256`, `shell_sha256`, `agent_socket`, `socket_parent`.

PathBuf parsing accepts precisely the original Serde path-string domain.
Path restrictions, lowercase digest requirements, schema equality and the
authentication flag policy belong to later original Profile steps.

## Construction and qualification

Use `author_pool_profile_specification.py --runtime R --hepta H --output STAGED`
to reproduce HIA and composition. Use
`tests/hia_native/public_process_observation/build_pool_profile_specification.py`
with `--runtime R --hepta H --cold COMPLETE_COLD --output NEW_BUILD` for actual
construction by the admitted fixed HIA compiler. No source-only author result
substitutes for this construction.

The test observer appends a small reporting bridge to the complete unchanged
original profile.rs, keeps the original required Cargo versions/features and
calls `serde_json::from_slice::<Specification>` directly. It reports all field
bytes on success and actual display/category/line/column on failure. Its
installed-configuration stub always refuses; it cannot qualify a Profile load.

The original 861 comparisons remain byte-for-byte and in their original order.
Two additional cases use the full 262144-byte input limit: a root JSON string
of raw DEL bytes and a DEL string in the boolean field. A raw DEL byte expands
to six bytes in Rust Debug output. The root case requires exactly 1572930
message bytes and 1572994 response bytes. See
`pool_profile_specification_capacity.md` for the complete layout bound.

The current gate requires all 863 comparisons and 40 framing/capacity records
(45 additional native calls, 908 calls in total). Each new large diagnostic
also uses zero/header-short/one-short/exact output capacities and one-short/
exact workspace capacities. The exact workspace check simultaneously uses
exact output capacity and verifies that the copied input is unchanged.
A written capacity argument or generated source is not a passing executable
gate; only its actual qualified report establishes these observations.

This component does not qualify full Profile load, installed configuration
policy digest, SSH agent identity, private root custody, pool startup or the
public observation route. It does not replace the retained worker/owner
lifecycle qualification. Those compositions remain separate prerequisites.
