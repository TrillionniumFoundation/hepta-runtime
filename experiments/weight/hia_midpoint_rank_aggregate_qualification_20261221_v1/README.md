# HIA midpoint cut and ordered rank aggregation — frozen 24+16 qualification

This commit records the preparation snapshot. It is not an actual functional result.
The root agent owns the unique normal execution request in `driver/REQUEST_FROZEN.json`.

- Scientific key: `wsp601614-hia-midpoint-cut-aggregate40-20261221-v1`.
- Frozen protocol: 93,254 bytes, SHA256 `bb3bc3a982845c5db87d59021c4c853cc893baf8c94ddcbab8852e594c858d38`.
- Request: 1,364 bytes, SHA256 `226639eeb2a75146cfaf16196f4b077aa8fe9eecff162e959e2602e7c5cb1270`.
- 166 complete source/platform input pins, 31,360,648 bytes. Platform binaries are pinned at their actual installed identities; they are not duplicated in this source package.
- The original integer compiler closure is 99 files / 2,224,700 bytes from Hepta `a2bc7dd6d479ca667098b83bc4c9fcce87e92580`. This is distinct from the historical 52-file floating-point research compiler closure.

The v1 source is retained at runtime commit `3d39414b7304f0cfe374245579efe25b45e3d4e9` under `experiments/weight/hia_midpoint_rank_aggregate_source_20261221_v1`. The exact v2 difference changes only the aggregate foreign-buffer extent from 128 to 10,400; the input may reach 10,272 bytes and output 10,400, while workspace remains 128. Target mathematics and the independent reference are unchanged.

One separately bounded source-text generation completed (tool chunk `064f3c`, exit 0). Its complete text is 99,627 bytes, SHA256 `0f878818e359419f087cf5d353c6e5cacde8f8d483126248aabd64e718140277`, with 13 functions and 107 blocks. Generator CPU was 0.047044946 s and wall 0.050006016 s; its whole process CPU was approximately 0.122978 s. It performed zero compiler, fixture, reference, ELF-load or native-target calls. This preparation cost is separate from the proposed functional run.

The once-only gate admits 24 cut calls and 16 aggregation calls, with 40 independent reference calls, one build, complete three-mapping frames, full u64 returns, and complete MXCSR checks. It retains all 120 input/reference/native frames, 120 mapping closures and 169 durable events. The 21 worker file caps total 7,617,536 bytes under an 8 MiB total cap; no compression assumption is used. The unchanged resource envelope is 30/31 CPU seconds, 40 s child alarm, 45 s watchdog, 55 s outer timeout, 1 GiB address space, child 4 MiB per file, and parent 32 MiB.

The complete preparation archive contains 162 members, 721,743 bytes, SHA256 `e53bb3e4d7dd798639029901293e29341d7ca184b54e3ba940f47b6f46e8f7cb`. It is saved as Library `libfile_fde3_f-5538960626e08191925454ec49269ab1_8da960a3c0b48191a74898256d846263`, version 0. The original Library response, local identity/version attributes, archive bytes and exact protocol member were checked before the final normalized retention receipt was written.

No old 36/48/56/9093/18117/real319 qualification is repeated. This does not qualify the real saved-q range for the new cut input domain, the whole planner, full-input machine refinement, model quality, deployment, or the live MCP profile. Actual results, if root later admits and executes this request, belong in a separate result record.
