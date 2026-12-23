# HIA owned-buffer transaction ABI

Entry: `w3a_owned_transaction_v1(src:readbuf, out:mutbuf, workspace:mutbuf) -> u32`.

The source uses `hia-asm.v1 hepta.hia.program.v8`. All integers in the byte buffers are little-endian. The qualified external observer supplied three valid, pairwise-disjoint allocations on x86-64; the caller owns allocation validity and lifetimes.

## Inputs and protected region

| Buffer | Half-open interval | Meaning |
| --- | --- | --- |
| src | [0, 9988) | Complete original image O |
| src | [9988, 19976) | Complete candidate image C |
| src | [19976, 19980) | Norm decision, canonical u32 0 or 1 |
| src | [19980, 19984) | Quality decision, canonical u32 0 or 1 |
| workspace | [0, 9988) | Independent mutable work allocation |
| out | [0, 30092) | Metadata and three complete work snapshots |

The editable region in each image is [6912, 9984), exactly 768 F32 words. All 6,916 other bytes must match. The final word [9984, 9988) is protected. The kernel checks exponent bits for finite original and candidate edited words. Signed zeros, subnormals and finite extrema are permitted. It does not parse a safetensors header or establish an image's external identity.

## State transition

Before any write, the kernel validates exact buffer lengths, canonical decision words, original edited-word finiteness, protected-byte equality, and candidate edited-word finiteness. It then:

1. Copies all O bytes into workspace and snapshots workspace.
2. Copies C's editable region into workspace and snapshots workspace.
3. Retains the candidate if both decisions are 1; otherwise copies all O bytes back.
4. Snapshots the final workspace and writes the metadata.

The policy decision is applied after the candidate has been written to the isolated workspace. A caller requiring pre-admission must enforce that policy before invoking the kernel. This order is useful for explicit rollback qualification.

## Output

The first 128 bytes contain sixteen u64 fields in this order:

| Index | Field |
| ---: | --- |
| 0 | Magic bytes W3ATXN01 |
| 1 | Status: 0 retained, 8 restored |
| 2 | Phase bits: 11 retained, 15 restored |
| 3 | norm decision OR (quality decision shifted left by 1) |
| 4 | Number of changed F32 words, including signed-zero bit changes |
| 5 | Original bytes copied: 9988 |
| 6 | Candidate bytes applied: 3072 |
| 7 | Original bytes restored: 0 or 9988 |
| 8–10 | Each snapshot length: 9988 |
| 11 | Image length: 9988 |
| 12 | Editable start: 6912 |
| 13 | Editable byte count: 3072 |
| 14 | Input length: 19984 |
| 15 | Workspace length: 9988 |

Snapshot intervals are [128, 10116), [10116, 20104), and [20104, 30092). They are read from the actual workspace at the corresponding stage. A successful retain has snapshots O, C, C and final workspace C. A successful restore has snapshots O, C, O and final workspace O.

## Return values and precedence

| Value | Meaning | Payload writes |
| ---: | --- | --- |
| 0 | Retained candidate in owned workspace | Complete transition |
| 1 | Incorrect workspace extent | None |
| 2 | Incorrect output extent | None |
| 3 | Incorrect input extent | None |
| 4 | Noncanonical decision word | None |
| 5 | Nonfinite original edited word | None |
| 6 | Changed protected byte | None |
| 7 | Nonfinite candidate edited word | None |
| 8 | Explicit rejection followed by complete restoration | Complete transition |

Length checks have the order 1, 2, 3. For valid lengths and flags, validation scans all words/bytes before selecting the priority 5, 6, 7. Returns 1–7 leave the complete output and workspace untouched. The external ABI observer also checked that the high 32 bits of the return register were zero.

## Conditional correctness

For each byte-copy loop, after k iterations the first k destination bytes equal the corresponding source bytes and no destination byte outside that prefix has been written by that loop. Induction gives complete O after the first copy; protected-byte equality gives complete C after replacing only the editable interval. The restore branch applies the same invariant to all 9,988 bytes. The snapshots therefore describe the actual work allocation, conditional on the declared byte-operation semantics and normal execution.

All address offsets in this program remain within their validated payload extents; loop counters and arithmetic are bounded far below u64 overflow. These source properties do not make arbitrary raw pointers valid or establish correctness of every backend.

The guarantee covers normal-return memory transactions. It does not include process termination during a copy, shared concurrent writers, hardware faults, persistent file recovery, optimizer moments, recurrent state, caches, Belief, Reset state or a running model's activation. Those require separately owned state and verification.
