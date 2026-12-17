# Fixed source snapshot cold audit

This additional observer qualifies Hepta
`ce346543d35f1ce21f5322856597e7015815e250`, full tree
`cf4af12ab51470da3fb5f841a2f12b45d1ded07d`. Runtime is only the repository hosting
this independent workflow; no Runtime product build or integration result is
claimed here. The existing 21328/e54 joint qualification remains separate.

The workflow admits all 3,492 source files against exact Git blobs and SHA-256,
the 1,216-member cold closure and unchanged original 28 source/refusal controls.
Its observer fixes the local tools namespace before any project import, runs
under `-I -S -B`, and rejects altered, missing, extra, ignored, linked or cached
source files. The original replay creates its own fresh source-only copy and
runs the complete original qualification under 180 seconds plus 3 seconds of
owned-process cleanup. Those limits, 38 phases, both compiler generations and
original checks are not changed. The 15-minute CI job budget includes setup
and retained artifact upload; it does not enlarge the nested cold allowance.

The same tree's earlier local 7402 cold timed out at 180.622659 seconds with
12 of 38 phase records completed. Its 244,103,702-byte local raw directory was
lost in an environment reset before upload; only explicitly labelled observed
fields and original hashes remain. This new run is a new observation, not a
restoration of that raw directory, a retry that rewrites its outcome, or a
cross-host performance comparison. Original failure and successes keep their
own source, environment and process identity.

All original stage outcomes, cold owner reports, phase indices, source export,
logs and remaining evidence directories are retained on success or failure.
The observer alone invokes no native candidate, compiler, solver or full cold.
Only the separately named original-cold CI step invokes the actual qualification.
Passing that step would qualify this fixed Core profile on this environment;
it would not prove general compiler correctness, stable timing on every host,
whole-product selfhosting or a joint production release.
