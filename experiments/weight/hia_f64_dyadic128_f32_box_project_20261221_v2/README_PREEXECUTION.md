# Exact F64 / dyadic128 centers-to-F32 box planner

This independent HIA export preserves the original Q147 F64 center and exact
128-bit dyadic radius. It computes deterministic nearest storable F32 values
inside each coordinate interval; full196 R4, model behavior and NDU stay separate.

The reviewed source and one-shot 44-call protocol are frozen before native
execution. Four valid batches contain 1,360 coordinate outputs, with 33
structural refusals and seven exact empty intervals. Empty intervals return 8
and keep completion magic zero even if scratch or a preceding row changed.

The initial independent review blocked two control defects. Their original
source and findings remain retained. The revised entry propagates row status
and the parent requires a complete typed terminal with paired intent/return
counts. Forty-nine synthetic control cases passed; none is native or model work.

Actual checkpoint-derived input words and independent expected outputs remain
in the private evidence package. Published manifests bind those exact bytes.
The frozen compiler is identified by COMPILER_FROZEN_MANIFEST.json. Workspace
paths and the unique execution key are part of this research protocol, not a
generic execution entry point or production deployment authorization.

Preparation status: final independent preexecution review PASS. No assembler,
ELF load, native entry, model, new checkpoint, or training has run at this commit.
