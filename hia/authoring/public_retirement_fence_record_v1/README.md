# Private retirement fence record predicates

This HIA component checks a supplied retirement-record document against the original query bindings, record schema, fixed claims, timestamp, host scope, supplied directory/lock identities, and canonical bytes. It is a pure data component. A successful return does not acquire a lock, observe a real directory or process, publish a fence, establish durability, activate a public route, or authorize old-stack removal.

The reference is the observed deployed retirement helper, 15,970 bytes, SHA256 `eaabdc3065ec4650625ff375bbcf9683d16357a42a40f257109d60f3bfe031ef`. Qualification executes seven unchanged original functions extracted as AST nodes, with their original constants. File reads, file metadata and identities are supplied by explicit fixtures. The final component retains the same original assertions after the implementation fixes described below.

## Implemented decisions

After private-frame and JSON admission, the query receives the published original non-management binding checks. It must be an object with a valid job ID, lowercase request digest, absolute original job directory ending in the matching jobs/job_id components, and matching unit name. Management-only fields do not add authorization here.

The record must contain exactly the original sixteen keys. Four binding strings must equal the query. Original schema/backend/history/helper claims and exact boolean types are enforced; the creation timestamp must be an integer strictly between zero and 2^63. Host aliases follow the original ASCII grammar and, when supplied in the query, must match. Directory and lock records must each have exactly device, inode and uid, with integer values equal to the six supplied unsigned 64-bit observations.

The final check compares the complete supplied record to the original canonical encoding: sorted keys, compact separators, ensure_ascii, no nonfinite values, and exactly one final newline. It compares bytes in place and does not construct or publish a fence file. It preserves original distinctions between booleans and integers, integer/floating syntax, negative-zero spelling, Unicode escape case and literal UTF-8.

## Private ABI

The application receives read-only input and two mutable buffers. Output and workspace must each be exactly 131,072 bytes.

All header words are little-endian unsigned 64-bit integers:

| Offset | Content |
|---:|---|
| 0 | Eight literal bytes `HRLFC001` |
| 8 | Version 1 |
| 16 | Query JSON byte count |
| 24 | Record JSON byte count |
| 32, 40, 48 | Supplied directory device, inode, uid |
| 56, 64, 72 | Supplied lock device, inode, uid |
| 80 | Literal `[` |
| 81 | Complete query JSON |
| 81 + query count | Literal comma |
| 82 + query count | Complete record JSON, including any canonical final newline |
| 82 + query count + record count | Literal `]` |

The exact input length is 83 plus both JSON byte counts. Query and record extents must be nonempty. The record is at most 8,192 bytes; the combined JSON array is at most 65,536 bytes. The retained decoder admits at most 512 nodes with its existing depth setting of 64. The original decoder's depth convention is retained; no broader Python recursion-domain equivalence is asserted.

The input domain is strict Unicode-scalar JSON with decoded duplicate keys rejected. It excludes arbitrary Python objects and isolated surrogate code points. It also bounds supplied identity observations to unsigned 64-bit values. Record/schema comparison is not claimed outside that domain.

| Return | Meaning |
|---:|---|
| 0 | Original record data predicates and canonical bytes agree under supplied observations |
| 16 | Query is not an object |
| 17 | Original query binding invalid |
| 19 | Record schema invalid |
| 20 | Record does not match original query binding |
| 21 | Claims, timestamp or host scope invalid |
| 22 | Supplied identity comparison invalid |
| 23 | Record bytes are not canonical |
| 0xffffffe0 | Private frame invalid |
| 0xffffffe1 | Output/workspace capacity invalid or decoder capacity failure |
| 0xffffffe2 | Private JSON syntax/Unicode failure |
| 0xffffffe3 | Retained parser capacity exhausted |
| 0xffffffe4 | Decoded duplicate key rejected |

Output contains the retained decoded arena; it is not a public result document. Workspace is private scratch state. Predicate rejection can follow parsing and therefore can leave decoded data in both mutable buffers. Frame/capacity rejection before parsing does not mutate them. Native and independent-machine comparisons include the complete buffers, not only return codes or written prefixes.

## Actual qualification

The fixed development B3 compiler is 646,696 bytes, SHA256 `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.

| Artifact | Bytes | SHA256 |
|---|---:|---|
| HIA source | 254,167 | `50b599ad1c7752dd9d15b4743e538635bfd7982c34d9641fff658e0af03e58c7` |
| Native image | 338,516 | `33c59cf41361e1562334dc539ab3dd8d3b5531b795522b0ae49121e605465dc0` |

Qualification completed 286 real native calls and 286 IndependentMachine complete-output/workspace comparisons. Of these, 258 also execute the original Python record predicates under explicit OS fixtures. The remaining calls cover private input/frame/parser/capacity contracts. Five cases restore prior nonzero output/workspace bytes into separate native child processes; this does not claim reuse of the same physical allocation.

Eight optimized-interpreter attempts were rejected before output creation. The complete native report is 336,270 bytes, SHA256 `114d58a3d461d142db74700487e37dc4c668fc0f714bd74a3e9dafd6c31a7e97`. Independent review checked all 286 unique case labels and 272 distinct input byte identities; calls are not represented as 286 distinct input documents.

The cases include missing/extra keys, all nonobject record/query kinds, binding mismatches, exact boolean types, timestamp boundaries, host matching, all six supplied identity fields, integer/floating/negative-zero distinctions, Unicode canonical escaping, exact byte spelling, malformed frames, duplicate keys and parser bounds. Each native call uses the preexisting pinned guarded application observer, read-only source and a sealed executable image. The original per-call VM, native CPU and subprocess limits were retained. The completed qualification job is `1a273b51d88-10ced-17842`; its authoritative state is succeeded, exit 0, complete durable output and no timeout.

Node-capacity refusal is covered. Exact two-sided tests at depth 64/65 and the combined 65,536-byte input limit are not included in these 286 calls. Exact Python JSON-decoder resource exceptions and error text are also outside this private predicate qualification. Public integration must handle those distinctions explicitly.

Selected source and observer inputs are captured before and after execution. Direct authoring modules are pinned by their complete Git blob identities. This is not a complete transitive or in-memory dependency seal. The compiler and these results remain development evidence, without current cold-package, installed selection or public runtime qualification.

## Retained development failures

Three unqualified attempts remain documented:

1. The first author used floor division, which the retained authoring language does not support. Authoring failed before native compilation. The implementation now checks unsigned overflow with exact constants.
2. The second build read numeric lexemes from the decoded arena. The retained decoder actually records their positions in the read-only JSON input. The original valid-record case failed in IndependentMachine before native execution.
3. After correcting numeric reads, a null-query case exposed another mistake: scalar raw spans use the existing start/length fields, while string/container spans use the extended fields. Separate raw-span helpers now preserve that ABI.

The final fourth build passed the unchanged original comparison suite. None of the earlier compile-only results is treated as semantic qualification. Full failure details and exact predecessor pseudocode are retained in the development receipts. The unchanged author and qualifier are shared with the current files; their complete identities are recorded instead of storing redundant copies.

## Reproduction

Use an isolated Linux x86-64 development checkout and the exact referenced Hepta author modules. Supply the original reference and query pseudocode retained by the published sibling retirement-query component. Each output directory must be new.

```sh
python3 -I -B author_record.py \
  --hepta /path/to/pinned/Hepta \
  --reference ../public_process_retirement_query_v1/reference/launch_retirement_observed.py \
  --query-pseudo ../public_process_retirement_query_v1/query.pseudo \
  --output /new/record-source
```

The development build receipt records the retained compiler and compile-stage invocation. `qualify_record.py --help` describes the explicit Hepta/build/probe/output arguments. It uses the preexisting application observer and supplies no production filesystem authority.

Current integration still requires a real filesystem owner, directory/lock/fence identity and lifecycle semantics, durability publication and reconciliation, public controller/route registration, source-matched cold construction and installed acceptance. All of those qualification flags remain false here.
