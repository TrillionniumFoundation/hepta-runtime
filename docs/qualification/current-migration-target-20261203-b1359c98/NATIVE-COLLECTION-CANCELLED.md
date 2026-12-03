# Exact-head native collection cancellation

Source remains `f737e28f5dafa862b5993f246074e224c87b61d1` / tree `9b52bb9d96cc6f96ff5f4ecbdff1a2aab8bb187e`. This checkpoint changes evidence only. The previous current-target and original historical-source successes retain their original identities.

The original [Native workflow 47090816748](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47090816748) ended **cancelled** in [collection job 144214613594](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47090816748/job/144214613594). All eleven original native partitions had passed. The actual collector reported `NATIVE_COMPONENTS_PASS` for 226 checks and the original Rust-input preparer reported `ORIGINAL_NATIVE_READY` for 81 recipes. The archive emitted a complete transport digest immediately before GitHub cancelled its step. This is not a successful collection job: the eight original recipe groups and final join were skipped.

The job's existing allowance is fifteen minutes. The cancellation at 11:37:42 UTC follows the 11:22:42 setup by approximately 900 seconds, so the observed timing supports budget exhaustion. A separate cancellation-initiator event was not read; that causal statement remains an inference. No source-head update, cancellation request, rerun or budget increase was performed by this work.

`native-collect-cancelled.log` is the full decoded original job log returned by GitHub. `native-collect-cancelled.json` binds its complete UTF-8 bytes and identifies the actual retained failure artifacts. Those two binary archives were listed and their published digests read, but their complete contents were not independently downloaded or verified here. The complete archive-status line does not waive the original step outcome or original-reader requirement.

The same-source Rust CI and older #321 final native join are separate invocations. Their later results cannot replace this failure. Installed MCP/adopt/rollback/cold qualification remains HOLD.
