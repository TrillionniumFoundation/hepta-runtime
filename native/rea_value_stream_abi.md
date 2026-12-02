# Private incremental REA Value owner

This component is the private replacement for the complete `serde_json::from_reader::<Value>` conversion in `src/mcp/rea_worker_transport.rs`. It is separate from the existing syntax scanner. The production sources are `rea_value_decode.hepta` and `rea_value_finish.hepta`; their authoring sources and source relations are in `authoring/rea_value_stream_v1/`.

The implementation is under qualification. It is not yet selected by the default parent or declared qualified for the maximum public reply. The four original parent methods and the previous scanner/reader qualification remain distinct evidence. The numeric child call and large reply scheduling require their own complete qualification before the default route changes.

## Ownership and call boundary

Both modules use the ordinary six-argument HIA flat ABI: one read-only request, one output view, and one mutable workspace. A single native parent owns the workspace for the entire conversion. Public JSON cannot supply workspace offsets, native entry addresses, or descriptors. Native code images and all their input identities must remain retained and immutable until the last continuation finishes.

The decoder admits at most 3,288,334,336 external bytes, including whitespace, using the original reply limit supplied at initialization. Each external feed contains at most 65,536 bytes. Parsing produces an owned tree with decoded UTF-8 strings and canonical finite number payloads. Input chunks can be released after the call; numeric tokens and decoded RawValue strings have their own retained arena spans.

There is no 8 MiB payload alias. The arena grows explicitly without changing the original reply or nesting limits. A caller must preserve every existing workspace byte and zero the extension before replaying the unchanged growth request. A growth response does not advance the sequence or change the workspace.

The outer owner checks cancellation and the original absolute deadline between each HIA continuation. It must continue to own and join the sole stdout reader; it must not release process admission before stdout and stderr readers have joined. Parsing and serialization errors enter the original kill, wait, reader-cancel, reader-join, release sequence.

## Decoder request

All fields are little-endian u64 words. The fixed header is 64 bytes.

| Offset | Field |
| --- | --- |
| 0 | `HRAVDQ01` |
| 8 | Operation: 1 initialize, 2 external feed, 3 external EOF, 4 numeric child ACK, 5 private continuation |
| 16 | Sequence; initialization is 1, every accepted later request is exactly previous + 1 |
| 24 | Total external bytes previously accepted |
| 32 | Count, as described below |
| 40 | Argument, as described below |
| 48, 56 | Zero |

Initialization has no payload, count is the existing nonzero reply limit, and argument is zero. The initial workspace is zero at its state word.

A feed carries exactly count bytes after the header, with count in 1..65,536 and argument zero. It is accepted only when the preceding external chunk has been consumed and no internal context or numeric call remains pending. EOF has zero count and argument and is accepted under the same boundary.

A numeric ACK is private to the verified numeric child. Count is 0 for a refused numeric Value or 1 for a successful number. For success, argument is the exact 1..32 byte canonical number length and the payload is exactly those bytes. For failure, there is no payload and argument is the retained diagnostic code, or zero for the original number-range classification. A successful non-number cannot be substituted for this ACK. The native bridge must bind the ACK to the actual immutable number input, returned status, and output of the retained child.

Continuation has zero count and argument. It resumes an unconsumed parent chunk or feeds the next bounded span of an independently decoded RawValue context. It does not increase the external byte count.

## Decoder result

The fixed result is 128 bytes, beginning with `HRAVDR01`.

| Word | Meaning |
| --- | --- |
| 1 | Status: 0 needs external bytes/EOF, 1 complete Value, 2 parse error, 3 numeric child required, 4 internal continuation required, 5 grow workspace |
| 2, 3 | Retained diagnostic code and parser position |
| 4 | Current parser context's byte count |
| 5 | Pending child kind; 1 is the exact numeric Value child |
| 6, 7 | Owned workspace span of that numeric input |
| 8 | Required workspace extent for status 5 |
| 9, 10 | Root node offset and used arena extent |
| 11 | Independent RawValue context nesting |
| 12 | Total external reply bytes |
| 13 | Internal phase |
| 14 | Last accepted request sequence |
| 15 | Tree schema version 1 |

Invalid requests return `0xffffffff`; insufficient fixed input/output/workspace views return `0xfffffffe`. The variable growth response is explicit status 5 rather than an implicit retry.

## Tree storage

The fixed parser region occupies bytes 0..77,824. The owned arena follows it. All node records are aligned to eight bytes and occupy 96 bytes.

| Offset | Node field |
| --- | --- |
| 0 | Kind: 0 null, 1 false, 2 true, 3 number, 4 string, 5 array, 6 object, 8 transparent RawValue alias |
| 8 | Parent node |
| 16 | Next sibling |
| 24, 32 | First and last child |
| 40, 48 | Decoded object key offset and length |
| 56, 64 | Decoded string or canonical number offset and length |
| 72 | Next allocated node, independent of the retained sibling order |
| 80, 88 | Reserved private fields |

Zero is the null node offset. Byte spans and parser-context snapshots share the same append-only owned arena. The allocation list remains complete even after duplicate object members become unreachable. No result is published until every original value and numeric token has been validated.

## RawValue semantics

Only an object's first decoded key can select the locked `$serde_json::private::RawValue` branch. Its value must be a string. The complete string is lexically admitted and decoded before the inner document is parsed, preserving outer string errors before inner parse errors.

The owner snapshots the parent's fixed parser state, current input chunk, and auxiliary stack in its own arena. A new independent parser receives the decoded string and the original 127-container limit. Parent byte position and grammar resume only after the complete child succeeds. Global allocation ownership, accepted sequence, and external byte count survive restoration. The successful wrapper becomes a transparent alias to the child root, so the final tree can be deeper than one parser context.

A later ordinary key with the same spelling remains ordinary, even if sorting places it first. Final serialization traverses the already-admitted tree and does not deserialize a canonical object a second time.

## Finalization and serialization

The finalizer accepts a 32-byte request: `HRAVFQ01`, operation, sequence, and budget. The decoder must be terminal with a complete external document and no active inner context.

Operation 1 initializes finalization with sequence 1 and budget 0. Operation 2 advances stable object-key merge sorting and last-duplicate selection, with a budget in 1..65,536. Comparisons use decoded UTF-8 key bytes. All input values were admitted before any duplicate is removed.

Operation 3 emits the next canonical serialization chunk. Its output budget is 8..65,536 bytes, and the output view must contain an additional 64-byte header. Tree traversal follows retained parent links, including transparent aliases, without imposing a second 127-container limit on the expanded result.

The result header is `HRAVFR01`, phase, chunk length, accepted sequence, cumulative serialized byte count, root node, used arena extent, and schema version 1. Phases are 1 sorting, 2 ready or rendering, 3 complete, and 4 invalid private tree. The returned byte count is 64 plus the actual emitted chunk. Unused output tail bytes are preserved.

Numbers use the locked finite-number serialization produced by the numeric child. Strings use the original short escapes and lowercase control escapes, retain non-ASCII UTF-8, and do not unnecessarily escape slash. Objects serialize in decoded-key order; arrays retain their original order.

## Qualification boundaries

The initial development model exercises the authored high-level semantics and is explicitly not native evidence. Native gates construct both HIA images using the pinned d3e2/B3 direct profile and execute them through guarded read/output/workspace buffers. The reference independently executes the original locked serde_json 1.0.151 with float_roundtrip and raw_value through `from_reader::<Value>`.

The 1,361 retained original observations remain unchanged. New comparisons include complete serialized Values, duplicate keys, independent RawValue depth, invalid overwritten values, chunk boundaries, long keys, workspace growth, and fragmented output. Native image construction, original dependency projection, and default-public qualification are separate claims.
