# Stage 8 exact scope and complete derived source

This checkpoint records actual scope execution and complete source binding. Full project tests, the full workspace gate and actual CLI request inspection remain pending. No provider, input-count or model-generation request was made.

## Exact scope

Desktop job `1a23d46e70f-e37d-64ce` returned exit 0 with complete, durable logs. Nextest run `11e11994-3528-493b-8898-f55836905484` executed all 17 source-defined cases, with 17 passes and 2398 intentionally out-of-scope cases skipped. The owned call took 30.751004449 seconds, including 0.000913848 seconds of cleanup; the original 1800 + 3 second owner and original nextest limits/retry remained in force. The complete project gate is a separate unfiltered invocation.

The earlier zero-test invocation remains a failure in `../scope-selection-v2`; it is not replaced by this result. The formatter and original project fix records remain separate dependencies.

## Complete source binding

The candidate contains every one of the official upstream tree's 5389 members plus exactly 23 new files. Fifty-three paths differ from upstream. The complete source manifest remained `52c82de3e2542678ad6ddc9c71345d8b1c86eb514632fbff08d3a3e972296d06` before and after binding.

Upstream is `44918ea10c0f99151c6710411b4322c2f5c96bea`, tree `6c4d9c247f20ef879c8572eec76798edf9e96425`. The independently imported commit `65ff1dc04ebdfba864f46cd9c520d48fc9359753` has that exact tree. Only the task-owned checkout's Git metadata was rebound to this original tree; no source checkout/reset or source-file edit occurred.

The first binding attempt (`1a23d4c4d33-e37d-650f`) failed when local Git pack-objects could not create a thread. Its HOLD report and stderr are retained. The explicit successor (`1a23d4d9d4f-e37d-6525`) used one pack thread for both ends of this local public-object import, retaining the original 120 + 3 second limit and 1 GiB owner limit. It passed normal forward-index and reverse-worktree patch checks, then the existing full-source verifier. That verifier changes only its explicit allowed-path set; its verification logic is unchanged.

The complete cumulative patch is 270322 bytes, SHA256 `8aedd93190c6031ecc8fdbc264b3df9ca32c27887836dd41849c7044a06169dd`, Git blob `f235f0e5d5cc409954b190f4845a66596833abcf`. The ordinary `apply.py --verify-applied` receipt records APPLIED_VERIFIED for all 5412 registered files. It does not grant provider or experiment qualification.

All original source-before/after inventories and per-command stdout/stderr/receipts remain in the task directory. This small checkpoint includes the complete patch, verifier, manifest, scope outputs and principal binding records; a later full evidence archive will include every original intermediate record. Earlier HOLD attempts and their costs remain part of the ledger.
