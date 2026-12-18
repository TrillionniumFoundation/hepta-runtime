# Bounded native saved-head batches: fixed T qualification

The research MCP saved-head consumer previously rejected more than 2,048 unresolved states, although the fixed autograd2048 endpoint T has 5,970. This change keeps each qualified head/argmax ABI call at or below 2,048 rows and consumes the complete unresolved sequence through bounded, ordered batches. The existing Gamma34 screen, binary64 head and first-legal-argmax ELF bytes and numeric profiles are unchanged.

## Implementation

The input family remains the exactly bound 71,433 saved states. Eighteen Gamma34 calls produce the stable mask inside the consumer. Unresolved IDs are ordered by the original global index and partitioned into batches of at most 2,048. All batch input wires and ordered uint64 ID hashes are committed to `prepared.json` before the first candidate head call. Each batch requires both head and argmax budget before either starts. Scatter validates the entire batch, offset, IDs, mask, copied terminal words and actions before mutating the internal policy. Only a complete policy can be written and checked against the frozen policy SHA.

The maximum supported consumer budget is `18 + 2 * ceil(71433 / 2048) = 88`. This counts Gamma34, head and argmax calls only. Checkpoint descriptor/snapshot parsing and forward/inverse patch work have distinct counters. A partial budget may finish earlier complete pairs, then restores the original complete parent checkpoint through the existing owner. It never starts half a head/argmax pair. Generation/source/request bindings, immutable journals, same-key replay and interrupted-owner recovery semantics are preserved. The production incumbent and the existing production v9 ABI are unchanged.

## Actual validation

One offline locked main build and one filtered test build completed. The five new host integration tests passed; 2,841 unrelated tests were skipped. These tests cover full bounds, sparse global ordering and wire identity, scatter order and whole-batch rejection, partial-pair budget behavior, and the complete-policy gate. They do not invoke the native ELF or an Actor. The complete 678-file source manifest is pinned; this is not a full release qualification.

The sole subsequent MCP session made eight tool calls. It created a BP4 no-op anchor and the fixed T Q147 cohort, rejected budget 89, completed T with budget 24, rejected a changed request under the same key, replayed success, exercised budget 20, and replayed that refusal. Budget 24 executed three head batches with 2,048, 2,048 and 1,874 rows. The 65,463 stable states were proved by Gamma34 and reused. The assembled 71,433-action policy exactly matched the previously qualified T policy:

`e167f733f4bcad5c8ac0d46cccac6ad384d21d7d8248a50249f1f48a68180fd5`

Budget 20 actually completed the first 2,048-row head/argmax pair, refused before batch 1, published no partial policy, and restored every byte of the 17,592-byte BP4 checkpoint. Both immutable candidate and parent generations remained unchanged. Success and failure replays matched their saved journals without repeating native work.

| Measured work | Actual |
| --- | ---: |
| MCP sessions / tool calls | 1 / 8 |
| Gamma34 screen calls / rows | 36 / 142,866 |
| Head calls / actual head rows | 4 / 8,018 |
| Argmax calls | 4 |
| HIA F32 patch receipts | 3: parent no-op, T forward, inverse |
| Descriptor/snapshot parser calls | 9, inferred from successful source branches; not OS traced |
| New Actor / value DP / optimizer / integer-dot oracle | 0 / 0 / 0 / 0 |

The 8,018 head rows include 5,970 in the successful T path and the 2,048-row prefix in the deliberate budget refusal. They are not 71,433 newly executed native head rows. Prepared JSON was 144,925 bytes and complete policy JSON 144,375 bytes, both within the 512 KiB record limit.

The main build and filtered test build used 328.056696 aggregate cgroup CPU seconds, with observed cgroup memory peak 6,515,937,280 bytes. The MCP driver used 27.875717 wall seconds; the observed cgroup used 9.949841 CPU seconds and peaked at 443,662,336 bytes. All observed OOM counters were zero. Resource claims use `CGROUP_AFTER.json`; the lower post-exit systemd terminal memory summary is not used as a peak.

## Identity and scope

The tested binary is 93,613,528 bytes, SHA256 `ddea2f55fc1a79906776c6895dcb30a20cb4be30643459ef15d9fb6ff8cbcdd4`. The complete source manifest SHA256 is `7b0a73919679470fc481987dad59608ca513d46189f852eeb7b81666f8c0aa8a`. The eight-call protocol is `71d5b2e522ba3c6c3642c3f0824f096f25892c1636a75d235abb9c8b08018d58`; the actual terminal result is `1612a46758c19a6ef9e5c9ff2214d9c0f50350ab55b088285dc2295f386dfceb`.

This establishes ordered native consumption of the fixed saved-H T policy, bounded budget refusal, inverse restoration and idempotent replay. It does not establish a new model-quality improvement, whole-Actor or OpenBLAS bit equality, original-Actor regeneration, native body/Belief forward, global planner optimality, production admission or a real crash-injection test. Quality admission stays false. The historical direct endpoint planning failure is not rewritten.

The immutable private archive contains 198 original files and one content manifest, including all requests/responses, journals, full restoration artifacts, source delivery records, build logs and observed resource records. Checkpoints and private request values stay in the private archive. The two 93 MB binary copies remain on the original host; both were fully hashed during collection, with explicit omission entries. The archive is 822,252 bytes with SHA256 `f42d65a3acb715e8080f3ee742313af8d0f1f218c79b51c714ca3f24227c52fd`. Controller transport errors are preserved separately and do not represent extra scientific attempts.
