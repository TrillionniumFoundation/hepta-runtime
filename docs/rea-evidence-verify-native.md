# General REA Evidence verification in native HIA

The general verifier now implements the frozen original verify_record schema, validation order, numeric safe-integer rules, semantic digest comparison, complete error text and verification metadata. Its reference is the unchanged original Rust implementation, including its deliberately limited upstream qualification statements. It does not claim full upstream Zod qualification, exhaustive IEEE-754 coverage, provider truth or artifact authenticity.

## Qualified scope

The frozen original corpus contains 1,583 inputs: 591 successes and 992 rejections. It includes all declared subject format/architecture pairs, provider and committed-profile rules, all location kinds, finite f64 safe unsigned boundaries, coverage/environment rules, missing/extra fields, UTF-8 error-key priority after UTF-16 canonical sorting, display-only paths, worker-Value RawValue wrappers, and a 140,000-byte unexpected member name.

The real pinned compiler emitted each of the two new modules twice, identically, with its original profile. Native behavior executed all 1,583 cases, four additional chunking lanes and 78 control checks in 12.769638659 seconds under the original 120-second budget. All 31,151 captured calls were independently reconstructed in 7.426743459 seconds under the separate original 120-second readback budget. The reader checked all exact native output text, 613 native digest acknowledgements and 148 actual JS numeric acknowledgements. The reconstructed original five-segment stream is 7,118,127,961 bytes, SHA-256 bcf56f481ea1bd5725574f0266e36e36d424dce899a59133147a92e3ec79bb6b.

The original 5,502 source files and 95 complete prerequisites remained identical in bytes, modes and identities, with no adopted children and no task/fd leak. All 2,285 exported files were read back in full. Initial authoring failures and their complete sources are retained in the custody packet; they are not successful native executions.

This qualification is for the pure general verifier and its actual selected canonical/SHA/JS continuations. The public UniqueJson file parser, 8 MiB bounded workspace read, actual owned general-verification dispatcher, MCP default route and whole runtime remain separate open gates.

## Native modules

| Module | HIA source bytes | Source SHA-256 | Direct pinned B3 image |
| --- | ---: | --- | --- |
| rea_evidence_verify | 283847 | 9cee06a2e532d7d869291db16414c05b86ab57ad712643efe08a1f93878cf5c4 | 349459 bytes / 62339e77089ee4b56309b26efaeb2338dc4e62f9b20ae0bba9f069c3f4865311 |
| rea_evidence_canonical | 120014 | 4ed7fd760aa87da2044301fd182547fb1db35a2038e4bb07316058ae10e66822 | 163457 bytes / e789a24de67249065443e86d5b0025a0ad96a2b5afdcf9c3c28b8a927f106e0b |

The verifier has 5,295 operations, 1,305 blocks, at most eight block parameters and at most 59 blocks per function. The selected canonical module retains 32 original functions exactly; it changes entry, after_node and visible, and adds projection_profile. No compiler limit is enlarged. Composition files remain reproducible author recipes and retain their false execution flags; actual qualification is recorded separately.

## Verifier call ABI

The six-argument borrowed-byte entry receives the actual ready Value arena as its read buffer, an output buffer and a private mutable context of at least 2,048 bytes. It never writes the arena. Its caller must hold the actual ownership required by canonical sorting; the pure QA caller is not a product ownership implementation.

The context request occupies bytes 0 through 255, and persistent verifier state starts at byte 256. Request fields are little-endian 64-bit words.

| Offset | Meaning |
| ---: | --- |
| 0 | HREVRQ01 |
| 8 | Version 1 |
| 16 | Operation: 1 initialize, 2 actual JS reply, 3 actual digest receipt, 4 render terminal text |
| 24 | Sequence, starting at 1 and increasing exactly once per accepted call |
| 32 | Actual arena root, including a possible transparent RawValue wrapper |
| 40 | Actual arena used bytes |
| 48 | Payload length: 0, 128 for JS, or 80 for digest |
| 56 | Actual callee return extent, equal to the payload extent |
| 64 | Text budget 1 through 65536 for operation 4; zero otherwise |
| 72 | Reserved zero |
| 80 | Complete continuation payload |

The 128-byte reply is HREVRR01, version 1. Its words at offsets 16, 24, 32 and 40 hold status, sequence, root and used bytes. Offsets 48/56 hold error code and static label; 64/72 hold an untruncated dynamic unexpected-key span. Offsets 80/88 identify the pending Value node and canonical mode. Text calls report chunk length at 96, complete text length at 104, and terminal disposition at 112. Offset 120 remains zero. The return extent is 128 plus the actual text chunk. All unused output capacity remains untouched.

| Status | Meaning |
| ---: | --- |
| 0 | Verified; exact metadata text is available |
| 1 | Convert the pending numeric node with the actual bound JS/native number components |
| 2 | Compute the selected profile provider/parameters digest |
| 3 | Compute the original fifteen-field semantic Evidence digest |
| 4 | Schema or digest rejection; exact complete error text is available |
| 5 | More terminal text remains |
| 6 | Terminal text complete |
| 254 | Invalid private request or continuation |
| 255 | Invalid private arena/state |

Insufficient output or context capacity returns 4294967294. Invalid continuation controls leave the context unchanged. Public schema errors preserve the original validation order; private arena failures remain sticky.

An actual digest receipt is 80 bytes: HREGDR01, version 1, status 0 for a completed digest or 1 for the original canonical depth error, mode, selected node, used bytes, and the 32 actual native digest bytes. The selected node is the admitted profile for mode 2 and the actual arena root for mode 1. Numeric acknowledgements contain the complete original HRJSCR01 reply; classification uses its finite f64 bits, including accepted negative zero and rejection above 2^53 - 1.

Terminal text is streamed in caller-sized chunks. Successful text is the exact original serde JSON verification metadata. Error text preserves embedded NULs and complete arbitrary-length UTF-8 unexpected keys. Python does not render or select the product result.

## Canonical profile projection

Existing modes 0 and 1 keep their wire shape. New initialization mode 2 adds one 64-bit selected-node word to the original 40-byte request. It projects only provider and parameters at that selected object, renders that object at depth zero and stops at it without reparenting any Value node. All canonical continuation replies, JS acknowledgements, SHA behavior and depth limit remain those of the original stream.

Canonical sorting may rearrange object links into UTF-16 order. General exact_fields explicitly selects the UTF-8-smallest unexpected member, so a profile hash cannot change the error priority of a later schema check. The borrowed Value contents and parent links remain intact.

## Remaining integration

The worker Value decoder and the public UniqueJson parser have different duplicate-key and RawValue behavior. This verifier accepts the actual typed Value it is given; it does not authorize substituting the worker parser for UniqueJson. Public file ownership, path restrictions, size bounds, duplicate rejection, native dispatch, cancellation and final route registration must be qualified before public/default/whole status changes. Legacy removal is still gated on the whole deliverable.
