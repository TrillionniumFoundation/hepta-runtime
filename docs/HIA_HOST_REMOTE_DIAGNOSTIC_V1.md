# Host remote diagnostics in native HIA

This component retains the original Rust remote-helper error envelopes, lossy
UTF-8 decoding and Unicode trimming. It does not activate the public Host
controller. The normal author, original Rust observation author and complete
comparison driver are ordinary development commands.

## Source and actual qualification

The HIA source is 51,467 bytes, SHA-256
f13962eb430ee215c6c71a3f5377459c96fc966af67e0a387ea7d5f7c34a1b0f.
It has 15 functions, 171 blocks and 867 operations. The original compiler
limits remain unchanged. The strict d3 compiler produces a 68,808-byte image,
SHA-256 405599cc01d6fd157218b686053a0b1cc595239f67a360db4bc6787ec3d2a2a5.
No Rust, Python or libc is required to execute this component.

The whole original decode_remote_json and process_rpc functions are retained
unchanged in the comparison observer, with the original complete HostConfig
declarations. Only process_rpc's transport result is injected for its error
formatting comparison. This is separate from the already qualified actual SSH
owner and network lifecycle.

143,157 native calls passed: 74,458 lossy-decoding, 66,606 trimming, 1,403
nonzero remote-helper, 91 invalid-JSON envelopes, 140 nonzero process-helper,
171 malformed requests and 288 capacity/workspace controls. The 23 wide
cases are included in those counts. Every one- and two-byte sequence is
compared with the original Rust implementation. The complete valid Unicode
scalar range, malformed multibyte boundaries, deterministic random bytes,
Rust whitespace boundaries, whole 8 MiB stdout/stderr and a 134,217,696-byte
configured target are retained. Full output buffers, unchanged tails and
complete workspace buffers are compared.

For invalid JSON, this module receives the parser's exact diagnostic text.
The original observer supplies that text in this qualification. Wiring the
native JSON parser into the public controller remains a separate obligation;
the envelope comparison does not claim that integration.

## Borrowed-byte interface

Input HHSDQ001 has a 128-byte header of little-endian u64 words:

| Offset | Field |
| --- | --- |
| 0 | Magic HHSDQ001 |
| 8 | Version 1 |
| 16 | Operation 1 through 5 |
| 24 | Original Unix raw wait status, u32 |
| 32 | Configured SSH target byte length |
| 40 | Complete raw stdout byte length |
| 48 | Complete raw stderr byte length |
| 56 | Original JSON-parser diagnostic byte length |
| 64 through 120 | Reserved zero |

The payload concatenates target, stdout, stderr and diagnostic. Target and
diagnostic are strict UTF-8. Captured streams are raw bytes and preserve NUL
and invalid UTF-8. Header lengths must consume the complete input exactly.

Operations 1 and 2 expose whole Rust from_utf8_lossy and trim for independent
comparison and reuse. They require zero raw status, target, stderr and parser
diagnostic. Operation 3 formats the original nonzero remote-helper error and
trims both streams. Operation 4 formats the original invalid-JSON error with
untrimmed complete stdout. Operation 5 formats the original nonzero
process_rpc error with untrimmed complete stderr.

Output HHPORS01 is 64 bytes plus payload. Status at 8 is zero for operations
1/2 and one for diagnostic operations 3/4/5. Payload length is at 16; all
remaining header words are zero. Native return is 64 and the payload extent
is obtained from the checked header. Workspace is never read or modified.

An output shorter than 64 returns 0xfffffffe without modifying it. A malformed
request returns 0xffffffff without modifying output. Insufficient admitted
capacity returns the retained HGRWS002 growth record and 0xffffffd0: reason
2 and full required extent, or reason 3 for unrepresentable arithmetic. No
partial diagnostic is published. There is no new semantic stream or target
limit. The normal private batch-plan.v1 capacity profile is used unchanged.

## Remaining integration

The real public caller must preserve its original deadline, target
configuration, raw wait status and both complete borrowed capture buffers.
It must supply an exact native parser diagnostic for operation 4, retain all
result borrows through formatting, and expose the original public business
string. Public controller 108, remote helper installation, privileged ledger
and complete Runtime retirement are not qualified by this component alone.
