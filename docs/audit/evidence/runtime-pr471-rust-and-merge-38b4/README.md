# PR 471 original Rust gates and exact merge

The exact source and prospective merge jobs of original run 49467934077 both completed successfully. Each executed the recorded 2841/46 skipped all-features suite and 2796/34 skipped no-default suite, release builds, and their original binary controls. The two release images have the same full SHA256. Counts and skipped cases remain explicit.

The five original ZIP artifacts are unmodified, with every member read and hashed. Both complete official job logs are retained. Their reports preserve the limited JavaScript cancellation and stderr-backpressure scopes; data readback ran no product.

The authorized normal PR merge produced 7616e33b9aab8deca1caa2182f1902400822f2bd. Its actual parents are the leased base 70ff5927 and exact PR head 2e09032b; its tree equals the previously tested ab60f1d5 tree. No deployment occurred. Automatic post-merge push jobs require their own observations.

The prior audited cold integration and full original reports remain in the parent evidence commit d8a5d6da. The old 70ff/dafd cold timeout remains a separate failed attempt.
