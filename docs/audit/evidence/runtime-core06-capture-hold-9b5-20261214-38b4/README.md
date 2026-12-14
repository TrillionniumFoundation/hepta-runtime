# Original selected Worker capture attempt — HOLD

This evidence preserves the sole actual qualification job `1a2723762e6-10ced-159f5` against Runtime `9b5aff51053ab040b474880d49955dbb606d2216` (tree `fc6024484f05049f7f199183f2275d7f0d603fec`). The authoritative outer terminal is **failed, exit 1**. The original report remains **HOLD**.

## What happened

The new Runtime first observed one already-completed original artifact owner. It then admitted one new manifest request, kept the same request/owner/job identity through subsequent observations, and exhausted the original 120-second MCP call deadline. The underlying Worker launch had already returned exit 127 with `[Errno 13] Permission denied: '/proc/self/fd/18'`. Its own exit record says `timed_out=false`, `cancelled=false`, and zero stdout. This is distinct from the later client observation deadline.

The sealed Worker image, sealed original stdin and original cgroup identity receipts were persisted before the unsuccessful image execution. There is no successful child identity receipt or completed Worker result. The exact OS reason for EACCES is **not established**. This archive contains no new Worker launch, permissions change, security-property experiment, policy change, or replay.

The original five parsed lease records retain all five recorded identity/state fields, compared by unique lease identity; one new row is BOUND. The journal is sequence 13 with six BOUND rows. No release or garbage collection was performed. No artifact/read/ACK suffix was issued after the manifest failure. This is not an eleven-tool business campaign or whole-worker qualification.

## Original custody and scope

`original/RESULT.original.json` contains both semantic calls, every retained response/observation and 62 true check labels; these labels are not 62 independent tests. The exact FrozenOwner, PreparedRequest, native JobRecord, original stdin, remote runner, launch/exit/witness/capture receipts, ledger and complete before/after source map are included. All 5,406 tracked source entries are unchanged. The two source maps have identical full SHA256, independently checked against the final file-info response.

`readback/` and `SUMMARY.json` are explicitly later read-only derivations. The original driver source-control record has a metadata counting error: it says nine preserved definitions, while the actual named inventory contains eight. The original is preserved; the correction is recorded in SUMMARY. No qualification is inferred from that count.

The separate original four-profile build job `1a2722955c1-10ced-15929` is not reclassified by this launch failure. Its completed release binary is identified by BINARY-READY; unfinished test modes are not claimed here. Runtime source and all original job identities remain unchanged.

This branch only publishes existing evidence. It changes no Runtime production source, operator configuration or installed Worker bytes.
