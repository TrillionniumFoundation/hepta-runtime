# Native Worker startup: complete original phase evidence

This checkpoint preserves the entire two-version phase observation, including the first observer's preflight HOLD. It does not turn the earlier 23-call real-MCP attempt into a pass: that attempt still ended at hia_adopt with E_HIA_BUDGET under the unchanged 600000 ms context wall limit.

## Observed phases

The native entry, its sealed full-launcher, all 168 roles (79056748 bytes), catalog, original request bytes, and helper profile were held fixed. Only the diagnostic state-root argument was changed to a new private directory. No original durable business key was replayed; no context/adopt/rollback request was issued in this phase observation.

| Direct native observation | Work seconds | User CPU seconds | System CPU seconds | Result |
| --- | ---: | ---: | ---: | --- |
| Empty sealed input, complete role/capsule authority | 16.034112184 | 15.794453 | 0.199354 | exit 4; no mutable state created |
| First describe in the new state | 38.377057140 | 35.796143 | 2.058606 | exit 0; completed response |
| Describe in the same existing state | 36.041531899 | 34.460742 | 1.354549 | exit 0; exact same response bytes |

Each child retained 120 seconds of work and 3 seconds of cleanup. The original owned-process helper retained sealed input, WNOWAIT ownership and complete cleanup. The real H process 1a23c3527e4-e37d-51e2 was independently reconciled to succeeded, exit 0, complete and durable output, with no timeout or truncation.

The original failed MCP state and report were fully checked before and after and did not change. This is a mixed-candidate diagnostic, not a qualification of the failed E package or a same-release claim.

## What the complete traces show

The existing-state request has 355 processes and 354 fully joined fork links. Its bootstrap carrier lasts 19.712470055 seconds; its final describe carrier lasts 1.614588022 seconds. Seven fsync calls total 0.003106 seconds. The direct bootstrap child intervals are non-overlapping.

Twenty-seven Discovery custody carriers account for 19.527982950 seconds. The 27 direct artifact store-hash calls total only 0.046542883 seconds. The Store process in each custody carrier stays alive while companion helper calls run, so its lifespan cannot be added to the helper lifespans as if they were independent CPU costs.

The original kernel SIGCHLD records provide separate rounded child CPU evidence: all 27 Store processes are accounted for at SC_CLK_TCK=100, totaling 17.75 seconds user CPU and 0.21 seconds system CPU in the existing-state observation. Each Store maps the same four sealed native modules: 1037597, 1019733, 1038055 and 1028382 bytes. The traces contain syscall metadata only; read/write payloads were not collected. They support a repeated loader-computation hotspot but do not by themselves name an individual internal hash function.

The role identities and final two attribution reports are retained separately beside the archive. They were derived after the archive's fixed original-member snapshot and do not replace any original trace.

## Complete archived bytes

The archive contains all 100 original nodes, including 92 regular files totaling 17105837 bytes, from worker-phase-diagnosis-v1 and worker-phase-diagnosis-v2. This includes every original phase report, native stdin/stdout/stderr and owned receipt, all three full trace streams, state artifacts, and the analyses present at snapshot time. All original paths, modes, UIDs, GIDs and byte hashes are recorded in REMOTE-INDEX.json and checked against the actual tar members. The complete before/after source metadata and bytes were equal during transport.

The combined tar is 17367040 bytes, SHA-256 8b5943f8c7ba2665d1b571100bc8d3a3ed3e91d939a08e60e526e5047ed6f6ac. The gzip is 1391790 bytes, SHA-256 0c531540e1279015afdf8e499a6e23f74da2dc4aa042f9d8404f8c112c1a8626. Its full CRC/EOF and every indexed member were read back. The 31 binary pieces are storage fragments of that single complete stream, with ordered hashes in SUMMARY-v2.json; they are not partial test evidence.

Run python3 verify_archive.py in this directory to verify every archived byte and mode without extracting files. The independently executed reader returned 0 with empty stderr, preserved in INDEPENDENT-READER-REPORT.json.

## Preserved observer errors

The phase-v1 preflight incorrectly compared the wire profile digest with the distinct native-helper-manifest digest. It held before any native call. Phase-v2 separately verifies the exact original wire, the wire profile, the native helper manifest, and all output identity fields. It did not broaden a product acceptance condition.

The initial archive transport metadata writer also used literal escape text in its JSON terminator and in its preliminary Git-blob hash calculation. The original invalid metadata is retained as SUMMARY-v1.invalid-json, along with the exact original transport script. The strict metadata-v2 reader reproduced the JSON refusal, verified that the archive payload and all original files were unchanged, and recomputed the proper Git blob headers with a NUL byte. SUMMARY-v2.json records both the failed preimage and the correction. All 31 actual Git blob SHAs were checked against those corrected values. No native phase was rerun for this metadata correction.

No model generation, input-token counting, fresh-Agent qualification or loaded-memory qualification was performed by this diagnostic.
