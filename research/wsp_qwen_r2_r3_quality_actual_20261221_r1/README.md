# Fixed Qwen R2 and independent R3 results

See [REPORT_ZH.md](REPORT_ZH.md) for the complete Chinese report. This publication preserves two independent eight-question, four-arm studies. It performs no new generation, decoding, grading, fixture or statistical test.

- R2 (32,768-token cap): four authenticated answers, three correct, 28 unknown answer slots. Three base comparisons remain uncomputed because the fixed family is incomplete.
- R3 (8,192-token cap): original scoring completed once on 32 authenticated answers. Primary correct counts are 1/8, 3/8, 3/8 and 4/8. Fixed-family Holm p-values are 1, 1 and 0.75. All eight generation cells retain their post-ROW GPU memory-cap failures.
- R3's original complete grading RESULT and journals were lost after an archival process exited 137 and the temporary filesystem reset. Its original generation evidence and released prelaunch remain durable. This publication labels the retained 32 primary booleans and statistics as an original tool-observed projection, not a reconstructed RESULT. No rescoring was used to fill the gap.

## Layout

|Path|Scope|
|---|---|
|`results/R2_GRADING_PUBLIC_SUMMARY.json`|Unchanged previously saved public projection of the complete R2 grading result|
|`results/R3_OBSERVED_GRADING_SUMMARY.json`|Observed original R3 scores/statistics, retained cell resource failures and explicit retention limitation|
|`results/R3_KNOWN_PARTIAL_COST.json`|Disjoint process-tree CPU subtotal; unknown tails/provider CPU/billing stay unknown|
|`posthoc/`|Explicit posthoc finish-reason association; portable source changes only two path assignments and was not rerun|
|`source/r2/`, `source/r3/`|Nine exact original grading source files per study|
|`SOURCE_IDENTITY_MANIFEST.json`|All ten original source identities per study, including the withheld account-binding module|
|`PRESERVATION_STATUS.json`|What is retained, what is missing and which recovery is exact|
|`LIBRARY_REFERENCES.json`|Package filenames, sizes, hashes and versions; private locators are excluded|

The complete private prelaunch retains `formal_evidence.py`, whose literal provider-account bindings are omitted here. Consequently this public code collection is not a self-contained authenticated private-evidence runner. The historical `score_saved_cells_r2.py` filename also remains unchanged in R3. No source has been silently edited to accommodate an observed score.

The dataset has eight distinct questions. Thirty-two refers to four-arm answer slots; padded token slots are not actual nonpadding content-token counts. Neither study establishes full-benchmark author reproduction, statistical superiority, general reasoning improvement or a fair total-cost win over training.
