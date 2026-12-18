# Retained phase2 preflight refusal

The unique run of protocol `a6a27d6db36170064f448860253af1645c80c3088c0dc60f12222ba899a23690` failed before loading model kernels or making any native call. Actual new native/assembly/emission/link/Actor/optimizer/value-DP counts are all zero. The original full saved-state qualification remains pending.

The new guard incorrectly required both the first-layer body and the fourth Belief head row of BP4 to equal the original robust migration model. Existing stored F32 checkpoints show that w1 and b1 are exactly equal; BP4 legitimately changed its Belief head. Their w2 per-row word difference counts are `[48,48,0,48]`, and b2 differs in rows 0,1,3. Hidden H49 depends on the body and does not depend on the Belief output row. This is an overbroad prerequisite in the task wrapper, not evidence that a native score or model-quality gate passed or failed.

Preserve the original RESULT, supervisor, stdout, source pins and checkpoint-count diagnosis exactly. A future explicitly reviewed revision may require body equality and report the Belief difference while keeping all original BP4 terminal words, exact arithmetic bounds, full-state coverage and resource caps unchanged. No revision has executed in this commit.

Worker wall0.152646s; parent total wall0.543220s; worker maxRSS35944KiB. The complete original source, ELF images, launch identity and seven returned raw files are backed up in the Library archive identified in PHASE2_FAILED_LIBRARY_RECEIPT.json. This commit does not rewrite the original frozen protocol or its zero-native failed receipt.
