# Actual native application of fixed LP and PG heads

The source-frozen request was dispatched exactly once on 2026-12-15 at 07:27:43 UTC and completed successfully. It invoked the existing HIA-generated Linux x86-64 word patch image four times: LP forward/inverse, then PG forward/inverse. All complete uint64 return statuses equalled 1568.

| Arm | Changed Q words | Forward words matched | Inverse words matched | Belief words preserved |
|---|---:|---:|---:|---:|
| Fixed direct LP | 147 | 196 | 196 | 49 |
| Fixed projected supergradient | 98 | 196 | 196 | 49 |

Each native output rebuilt from the original A model matched the registered full target canonical identity. Each inverse used the actual returned forward buffer and restored the full original A canonical identity. All three original gzip files were unchanged. Scientific execution took 0.28849576100037666 wall seconds and 0.277165568 CPU seconds; wrapper wall time was 0.36390384300102596 seconds.

An independent retained-byte replay checked 1349 conditions, including all 784 returned parameter words, four full canonical identities, 44 output-manifest members and three original gzip identities, in 0.013535632002458442 seconds. It made zero additional native calls, model forwards or checkpoint model decodes.

This closes the scoped actual physical application/inverse blocker for these two existing fit53 head targets. It does not establish model improvement, live deployment, training superiority, global NDU optimality, a fully HIA-native research planner, or completed Rust/Runtime CI. No new model forward, DP, solver, training or weight candidate occurred. The v1 request was never dispatched. The v2 amendment changed only output/source location and request identity plus associated hashes, with unchanged operations and budgets.

All 46 original output files (1,647,916 bytes) and four metadata records are retained in the private repository as a 50-member archive, SHA256 e3bcb5be2bbb1c1e5c3232933f8080aaf09b10bb9a54b1a50e022b19dac3b18a. The archive contains actual returned buffers and the copied original native image, not reconstructed substitutes. File fsync and readback were used; directory fsync and power-loss CAS guarantees were not established.
