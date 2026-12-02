# Private fresh ELF Evidence flow

This HIA module is a continuation controller after successful actual report validation. It owns the next call, request construction, capacity retry, canonical and SHA sequencing, numeric continuations, fresh-record verification, semantic errors, and ready-tree commit. The mechanical owner calls a closed table on the same exclusive owned Value. It does not select keys, parse JSON, convert numbers, compute a digest, or choose a semantic error.

The fresh owned-Value controller has two real identical pinned B3 builds and complete behavioral qualification with actual parent acquisition and edit capability. Default-route and whole-runtime qualification are separate gates. The report failure path and general imported-record verifier remain outside this fresh constructor specialization.

## Calling convention and lifetime

Use the established six-parameter SysV borrowed-bytes entry:
`entry(input_pointer,input_length,output_pointer,output_capacity,work_pointer,work_capacity) -> u32`.
Output capacity is at least 66048 bytes. Private flow work is at least 2048 initially zero bytes and is separate from the owned arena and all callee work buffers. Input/output/flow-work/callee-work and immutable code are disjoint. The owner admits actual pointers and code identities; public JSON cannot manufacture a flow or callee ACK.

The owner retains the real Value capability and actual immutable callee images throughout. Every native callee receives the current actual arena pointer and extent where work kind is 1. No borrowed pointer survives edit reserve. The returned edit borrow is copied completely and submitted to this controller; its pointer is not dereferenced by HIA as an arbitrary address.

The report reply carries the resolved worker-object node. The actual Value and edit borrow retain the original root, which may be a transparent RawValue shell. These roots need not have the same offset. Initial lease admission checks the actual root node extent and the identical used extent, then passes the actual borrowed root to the appender. The immutable report reply still supplies the report/table/limitation nodes. Reserve must retain that same actual original root, used extent, finish sequence and finish entry.

No cancellation is injected inside the blocking original fresh constructor. The outer HIA operation retains the resulting owned record and origin before applying the original post-construction cancellation/partial-reference behavior.

## Input frame

All integers are little-endian u64. Header length is 64.

| Offset | Field |
|---:|---|
| 0 | HREFLQ01 |
| 8 | version 1 |
| 16 | op 1 initialize, op 2 acknowledge |
| 24 | flow sequence: 1 initially, then previous action sequence + 1 |
| 32 | callee: 0 for initialize, otherwise exactly the outstanding callee |
| 40 | actual return bits: 0 initially; actual u32 for native callees, actual signed-u64 encoding for edit functions |
| 48 | exact payload length |
| 56 | zero |

Initialize payload is exactly 160 bytes: max_file_bytes, max_entries, captured_length, zero (four u64), followed by the complete actual 128-byte successful HREARVR1 report reply. Limits have already been admitted by the original-compatible Input implementation; this controller also enforces their fixed ranges. The first action is real edit begin.

For a successful callee ACK the payload is its actual returned extent, copied unchanged. Commit returns 0 with an empty payload. A negative edit result, or the native reserved error returns, carries an empty payload; it becomes a distinct private failure. The full callee output allocation and before/after work are still captured by QA even when no ACK payload is published.

Short input/output/work returns 0xfffffffe. Invalid initialization, stale/repeated sequence, wrong callee or structurally invalid ACK returns 0xffffffff without modifying flow work or output. An admitted ACK whose callee frame is inconsistent produces a terminal private failure; it does not fabricate a public semantic failure.

## Output/action frame

Header length is 128. Return is exactly 128 + inline_length; bytes beyond that extent are unchanged.

| Offset | Field |
|---:|---|
| 0 | HREFLR01 |
| 8 | version 1 |
| 16 | kind 1 action; 0 committed success; 2 semantic construction error; 3 private protocol/resource failure |
| 24 | current flow sequence |
| 32 | fixed callee enum for action; zero for terminal |
| 40 | inline payload length |
| 48 | optional current-arena suffix offset |
| 56 | optional current-arena suffix length |
| 64 | work kind |
| 72 | reset flag, 0 or 1 |
| 80 | exact callee work extent |
| 88 | exact callee output capacity |
| 96 | reserve request extent for callee 2; committed root for success; failed stage for private failure |
| 104 | committed used extent for success; error code otherwise |
| 112 | actual failing result/details for private failure |
| 120 | zero |

The mechanical caller forms the native input as inline bytes followed by the bounded arena suffix, when present. Only JS op1 uses that suffix, to copy the pending original numeric lexeme. It checks the spans against the current owned arena and its fixed buffers. No independent semantic interpretation is performed.

### Closed callees

| Enum | Callee | Work kind / extent | Output capacity |
|---:|---|---|---:|
| 1 | actual edit begin(handle, output, 64) | 0 | 64 |
| 2 | actual edit reserve(handle, extent at header96, output, 64) | 0 | 64 |
| 3 | actual edit commit(handle, unchanged 64-byte retained-finish reply, 64) | 0 | 0 |
| 4 | qualified HREACQ01 Evidence appender | 1 / current arena capacity | 128 |
| 5 | qualified HREFNQ01 fresh finalizer | 1 / current arena capacity | 128 |
| 6 | qualified HRCAVQ01 canonical stream, semantic mode1 | 1 / current arena capacity | 65600 |
| 7 | qualified HRSHAQ01 SHA stream | 2 / 1184 | 128 |
| 8 | qualified HRJSCQ01 JS numeric controller | 3 / 512 | 128 |
| 9 | qualified HSJVAL01 numeric Value | 4 / 8192 | 32 |
| 10 | the original qualified finish entry retained by this actual Value | 1 / current arena capacity | 64 |

Work kind0 has no work buffer. Kind1 never resets. SHA resets at each pass initialization, JS at each numeric lexeme initialization, and numeric Value at each independent request. The owner may validate this fixed table mechanically but cannot substitute a different function.

### Flow order

After begin, the HIA appender either succeeds, returns the original non-array-limitations error, or yields a capacity request. Real reserve must return a refreshed borrow of the same logical lease before retry. Subject digest admission precedes the first canonical pass. Canonical emitted bytes are consumed by the actual SHA stream before a simultaneous pending-number or end-of-stream state is processed. Numeric conversion always calls the actual locked Value child through the qualified JS continuation.

The first native digest is installed by the qualified finalizer. Fresh record verification then checks variable fresh-factory clauses before a second complete canonical/SHA pass. The second digest is compared natively. The original retained finish entry then restores its ready UTF8 order through init/sort; its complete actual phase2/count0/total0 reply is forwarded directly to real edit commit. The controller publishes success only after commit returns 0.

Success inline payload is the first actual 32-byte digest. Header96/104 are the new root/used values that have actually been committed; the Value remains owned and ready for read-only response/session use.

Semantic error inline bytes are the exact full reason starting with "Evidence construction failed: ". Code1 is the original non-array limitations error, code2 the canonical depth error, and codes17..20 the qualified finalizer's four semantic errors. The outer native Failure factory receives those bytes; the mechanical owner does not construct a public JSON error.

A private failure has no semantic text. The owner preserves the actual failure and destroys the still-owned handle through the established cleanup path. A failed begin leaves ready ownership; a failed reserve, native constructor or commit leaves the actual active edit lease destroyable. A terminal flow accepts no further ACK.

## Qualification on 2026-11-29

The qualified HIA source is 105,138 bytes / SHA-256
534cb6824742dc93fb8dde40f7aa7960e3ac6c13ab063c838cf70254c3d3d766.
Two actual pinned B3 emissions produced the same 166,644-byte image /
bf1e6accc953e58e6941b3aebc8e3943d23b21fe111ff8e4764c152c8d66a673.
The unchanged compiler profile admits 1,768 operations, 372 blocks, at most
9 block parameters and 70 blocks in one function.

The actual gate retained all 200 original observations and 165 byte-exact
original successful records. An additional naturally constrained owned Value
completed real reserve, a moved mapping, refreshed borrow, retry and commit.
All 78 controls passed in 72.509602251 seconds under the original 120-second
limit. There were 230,528 captured calls, equal task and FD baselines, no adopted
descendants, and unchanged 5,502 original sources and 43 complete borrowed inputs.

Independent full readback passed in 44.354088333 seconds under 120. It reconstructed
230,528 original frames / 46,377,685,908 original five-segment bytes, SHA-256
ece8efe2188f12829cfec1b48852ff076644b29e903bfb0eb9d4c9ac1517c8c0.
All 166 successful records, including the capacity fixture, were compared again
with actual original outputs. Every retained-finish reply exactly matched its
actual commit input. The real mapping moved from 262,144 to 281,960 bytes.

The complete six-role capture body is 1,772,855,813 bytes / SHA-256
756aff51fbec0308bc8c1e1964700437f0a88ff13bf8fb1ac7257a02f2d51d6e,
followed by a separate 56-byte terminal footer. Its body digest differs from the
whole-file digest. Logical six-role preimages total 82,979,271,302 bytes.

All failed predecessors remain preserved: v1 observer timeout, v2 RawValue
original/resolved-root mismatch, and v3 successful original 200 cases with a
capacity fixture that never requested reserve. The successful successor keeps
every original assertion and deadline. Its additional capacity fixture uses an
explicit QA JSON producer with seven-byte writes and a one-millisecond delay,
so the real decoder grows naturally before limitations cloning requires reserve.

Complete source, captures, failures and independent readers are retained under
qualification/runtime-rea-public-envelope-20261128-2ac5/owned-evidence-flow-v1.
Author composition metadata records the source recipe; the separate qualification
manifest records the completed behavioral gate.
