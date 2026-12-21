# HIA inverse-add64 actual48 — V2

The fixed 48-case qualification passed using the retained 46,952-byte ELF from the first attempt. V2 performed 48 independent references and 48 target calls, with complete input/output/workspace pages checked byte for byte. No new assembly, verification, emission, compilation or linking occurred.

The first attempt is retained: compilation succeeded, but a seven-item tuple supplied to an eight-word fixture seed caused a pre-target failure. Its incomplete-collection and unknown-prefix flags are preserved. V2 uses a distinct claim and corrects only that seed plus explicit no-build provenance and acceptance wiring.

See [QUALIFICATION_REPORT_ZH.md](QUALIFICATION_REPORT_ZH.md), [FULL_LIBRARY_RETENTION_INDEX.json](FULL_LIBRARY_RETENTION_INDEX.json), and [AFTER_ONLY_COMPLETE_BYTE_REVIEW.json](AFTER_ONLY_COMPLETE_BYTE_REVIEW.json). Binary full-page streams and the exact ELF are retained in the linked Library archives. Original small artifacts and source files are copied without reserialization.

Scope: 32 semantic cases + 16 preflight refusals. The 18,117 real saved inverse calls remain unexecuted; all-domain machine refinement, live-provider activation, model/Actor/DP/training and production admission remain false or zero. Timer-resolution zeros are not zero computational cost. Aggregate observed CPU for both attempts is 1.652323578 seconds.

