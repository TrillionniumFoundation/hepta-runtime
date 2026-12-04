# Host process result pipeline

This private HIA pipeline implements the `process_rpc` result tail in the retained
`src/mcp/runtime/operator.rs`. Its semantic order is transport failure, unsuccessful
process status, strict `serde_json::from_slice::<Value>` diagnostics, and original
`serde_json::to_string_pretty` output. It registers no public selector and starts no
process. Python authors/builds/qualifies images; Rust runs only the independent
frozen-source oracle. Neither is part of this pipeline's runtime semantics.

## Request and response

All words are little-endian u64. The entry uses the ordinary six-buffer native ABI.
Input consists of a 64-byte header and exactly the three declared byte strings:

| Offset | Field |
| ---: | --- |
| 0 | `HPRRQ001` |
| 8 | Capture kind: 0 process completed, 1 original transport error |
| 16 | Original actor reason; zero for kind 0 |
| 24 | Original errno; zero for kind 0 |
| 32 | Original unsigned 32-bit raw Unix wait status |
| 40 | Stdout bytes, at most 8 MiB |
| 48 | Stderr bytes, at most 8 MiB |
| 56 | Retained configured target UTF-8 byte length |
| 64 | Stdout, then stderr, then configured target |

Kind 1 requires zero raw status and empty stdout/stderr. Unknown transport reasons
and out-of-range errno values for errno-bearing reasons refuse the frame. Target
is retained from the admitted configuration projection by the public call gateway;
this private frame does not independently grant authority to a target or command.
The original input loan remains immutable until the continuation settles.

Success returns the complete extent of `[HRCFGM01, 0, 0, text_length] + text`.
Original handler errors return the same envelope with status 1 and exact error text.
The complete extent includes its 32-byte header; no trailing NUL is published.
Unsuccessful process status reports the original prefix plus **untrimmed** Rust
UTF-8-lossy stderr. Stdout is not parsed on that branch. Invalid successful stdout
reports the exact serde error, including the existing line/column suffix, without
adding a remote-host prefix or the raw output.

## Fixed child graph

| Local child | Owner | Request | Normal child return |
| ---: | --- | --- | --- |
| 0 | Unchanged `serde_error.hepta` | `[HSJERQ01, 1, stdout_length] + stdout` | Complete `HSJERR01` diagnostic extent |
| 1 | Unchanged `serde_json.hepta` | `[HSJVAL01, 1, stdout_length] + stdout` | Compact canonical Value byte length |
| 2 | `host_processes_result_pretty.hepta` | `[HPRPQ001, 1, canonical_length] + canonical` | Pretty Value byte length |
| 3 | `host_processes_result_error.hepta` | Original `HPRRQ001` frame | Complete `HRCFGM01` error extent |

A transport or failed-status branch calls only child 3. A serde error calls only
child 0. A successful Value calls 0, 1, then 2. Both parser owners receive the same
**original raw stdout**. Diagnostics validates but does not serialize a Value.
The pretty projection never deserializes the canonical bytes; it preserves every
string/number token while inserting serde's two-space indentation. This matters
when a later ordinary `$serde_json::private::RawValue` key sorts first: parsing the
canonical object again would incorrectly reinterpret it as a wrapper. The lexical
formatter is deliberately a private canonical-byte consumer, not a new general JSON
validator. It also preserves valid flattened Values deeper than one deserializer's
127-container limit.

Both retained JSON images are freshly built through the same D6056 compiler tuple.
All five compile invocations use its admitted `history.v1` profile. That profile
governs compilation; emitted six-buffer manifests separately admit 128 MiB input
and output and 256 MiB workspace. It is not the obsolete `serde-json.v1` compiler
invocation used by older builders.
Their original maximum raw JSON size remains 8 MiB. Full-domain parser calls use the
declared 256 MiB workspace; canonical output capacity is 64 MiB. The private pretty
frame accepts at most 64 MiB of canonical bytes. Its output size is measured before
any result byte is published; actual output capacity is negotiated separately.

## Continuation and resource behavior

State magic is `HPRGS001`; the 112-byte descriptor at workspace offset 256 uses
`HPRGA001`. The descriptor words are magic, sequence, fixed child, delivery retry,
request offset, request extent, response offset, response capacity, ACK sequence,
child return, zero, zero, response extent, zero. Retained child, region allocation,
growth admission, redelivery and finish functions are imported with exact inverse
AST proofs after the one explicit descriptor-magic relocation. The result entry and
its exact frame admission are new. The retained finish's header-only return is
adapted to the complete response extent by a small wrapper.

`0xfffffff0` requests one fixed child. `0xffffffcd` is the caller's delivery-capacity
ACK; the continuation grows and requests the **cached same result** again, without
executing the child twice. `0xffffffd0` publishes `[HGRWS002, kind, required, 0]`:
kind 1 workspace, kind 2 output, kind 3 unrepresentable resource. Initial output
requires 32 bytes and the continuation asks for at least 4096 workspace bytes.
Grow by preserving existing bytes and resume the same immutable input. Header,
sequence, role, offset, extent, reserved-word and authorized-growth checks remain
explicit. Refusal/error child codes require zero delivered extent and propagate;
invalid framing returns `0xffffffff`. No callback parses or pretty-prints JSON.

## Custody and validation

`author.py` pins complete retained source bytes, executes captured source-support
bytes, records author/pseudo/source identities and inverse imports, and checks all
inputs again before publishing. `build.py` executes captured compiler-adapter
bytes, binds each compiler manifest's source and image bytes, calls the compiler's
admission recheck and rechecks all captured inputs.

The native qualifier runs the continuation and all four actual native children. Its
Rust oracle freezes the original process result tail with the original serde and
serde_json lock versions/features. It records exact Rust observations independently
of native results. Controls include malformed JSON and invalid UTF-8 priorities,
raw_value first/later-key behavior, a 253-container flattened result, numeric edges,
raw wait-status bits, lossy stderr, both exact 8 MiB capture boundaries, transport
reason/errno paths, growth/redelivery and invalid request/ACK/child frames.

Native qualification receipts are published only after actual execution succeeds.
Public-route registration, actual SSH capture, platform helper installation and
outer cancellation/EOF custody remain integration work owned by the main task.
