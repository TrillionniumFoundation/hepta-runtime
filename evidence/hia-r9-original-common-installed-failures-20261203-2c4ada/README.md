# R9 original common and installed failures

This directory preserves complete selected original failure bytes for Runtime `8dfed98c986b72136e06a67da2f0a6002cf4081f` with Hepta F `965a3043175d9f83e957e6fbd3b5e2cb975012fc` and D `f514e5c4853e053d7de3ff363dff80f39d0a05b8`. The common product remains **HOLD**. This is evidence preservation and read-only diagnosis, with zero additional native executions and zero model requests.

## Original outcomes

| Run | Original observation | Result |
| --- | --- | --- |
| [Common 47141120413](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47141120413/job/144376589762) | Native cold work 180.009090826 seconds; cleanup 0.021925854 seconds; deadline hit; zero remaining processes. The external tracer exited normally and did not hit its observer timeout. | Cold failed; later native stages did not run. |
| [Installed 47141121106](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47141121106/job/144376598128) | Toolchain work 64.441239753 seconds passed. Default-distribution native cold work 180.009284289 seconds; cleanup 0.007156208 seconds; deadline hit; zero remaining processes. No external syscall tracer was used. | Installation qualification stopped before any installed MCP call, adoption, rollback or recovery. |

The common trace is preserved in full: 9,570,167 bytes, SHA-256 `33cbe951678065a7778399001d878089a04432d05708561f8ee73ccf9f690418`. The observed partial trace has zero opaque execution calls. This does not claim that all sixty phases completed.

## Exact journal diagnosis

The reader checks the original AZ01/AZ02/AZ03 codec, live back-reference cache, journal headers and bodies across compressed chunk boundaries, node ordinals, kinds and sizes, against source at the pinned Hepta delivery. It includes positive and negative decoder controls.

Base completed 3,394 of 3,394 journal nodes. Each multi-module journal completed 23,937 of 23,937 nodes, but the original-multi archive exists with zero bytes and the modified-multi archive is absent. Journal completion does not establish archive sealing. Modified CLI completed 27 of 836 nodes; node ordinal 27 has 2,080,836 logical body bytes outstanding at the original deadline.

The earlier archive-presence inference in diagnostic v1 is preserved. Diagnostic v2 corrects it using the original complete ZIP directory. The original expired-URL HTTP 403 attempt is also retained. Neither diagnostic reruns the product or changes the original outcomes.

## Retained bytes and verification

The seven ordered `original-records.zip.part-*` files contain one 14,022,562-byte ZIP, SHA-256 `1c31b4bd3af6630d8466c498d1622fce6af8175db6723ef10e8d4f6a1631797d`. The archive contains 85 original files totaling 60,576,193 bytes, plus its manifest and context. Original selected ZIP members were completely read with local-header, deflate EOF, CRC, descriptor and SHA-256 checks. The two source GitHub artifact ZIPs were selectively range-read; their advertised whole-archive hashes are **not** independently verified by this evidence.

Run the ordinary read-only verifier from this directory:

```sh
python3 verify_original_records.py
```

It checks all seven Git blob identities, every part and concatenated archive SHA-256, the complete ZIP inventory and CRCs, every original file length and SHA-256, and the exact metadata copies. It executes no native product. Duplicate HTTP window buffers are omitted; the complete selected original members and their original readers, inventories and reports are retained.

The parent evidence commit `fd41c67f83f0219ac439a7a7df48c060648e7eab` separately preserves R8 traces and both the failed and corrected R9 observer controls. Those controls and their seven-file full Git readback do not close the common-product cold failure. The source fix is [Runtime PR 346](https://github.com/TrillionniumFoundation/hepta-runtime/pull/346).

R10 and later candidates are outside this frozen archive. No source, catalog, workload or native budget is changed here.
