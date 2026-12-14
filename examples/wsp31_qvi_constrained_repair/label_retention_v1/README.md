# WSP31: frozen label-retention successor

**Status: source and synthetic qualification complete; actual two-parent experiment not yet executed.**

This successor replaces the original sufficient margin-preservation constraint C delta >= 0 with the closed original-label constraint C delta >= -C theta. It reuses each parent's exact retained WSP31 baseline/selection and keeps the same target original row 0, physical 90-word head, immutable 806-byte prefix, radius 1 and tau = 2^-20. It runs no new baseline forward.

The original WSP31 negative certificates applied to the stronger margin domain. They do not prove that every label-preserving head edit is impossible. The new LP's negative claims are likewise limited to its closed exact-affine domain; floating machine-only preservation near ties is a separate scope.

## Frozen identities

- Scientific protocol: a6226b3b8fa3036094586efbe627f1c886d27b6dc2ae1c3cd2391aba0cf9716d.
- Qualification source seal: d3703b762a6e23421931e434a3d7a49a042bb016cb8dc24aa4df7a7d030be6ff.
- Synthetic qualification result: cd3c675337f4f0f437fff18feaed4d516c07c6343827c75511ce6374263bf5ea.
- Upstream scientific protocol: f448b7a342e79096c83fbb28fcc0d8c310a2cf7860733487a3e9212d7cc6ee57.
- Retained private WSP31 artifact: 041d314ad555801ad300ea65815b9112cff8957d64f4b1bcb105a6ef12af0fbe.

The 13-check qualification passed using exactly 2 tiny LP and 2 tiny QP calls in 0.825 seconds. It loaded zero actual checkpoints/training rows and called zero original model forwards or native kernels. The first wrapper invocation stopped at a missing source-seal read after transient scratch loss, before creating a child or calling a solver. Identical sealed bytes were restored; the sole synthetic solver attempt then passed. Both facts are retained separately.

The original v1/v2 qualifications remain historical evidence. They have not been rerun or relabeled as new model results.

## Planned actual experiment

Fixed order is raw then anchored. Each has at most one signed LP and one conditional minimum-norm QP. New maxima are 4 HiGHS calls and 2 conditional full candidate forwards: 236 original-oracle batches, 14,988 examples, 0 baseline forwards, 0 gradient calls, 0 test/holdout queries and 0 production writes. Inner science deadline is 1,800 seconds; transport and provider limits require a separate frozen request.

The exact original Fraction RHS stays separate from directed solver rounding. Reachability uses the unchanged 90-coordinate LP point's exact fixed-tau/R/box witness; the reported signed t has a separate exact audit. Candidate checks use Fraction(encoded new F64) minus Fraction(parent F64). They include the original QP feasibility/gap and the exact first-argmax tie rule, followed by the full original NumPy oracle.

Primary acceptance combines all original v1 gates with fit/development mean CE and Brier nonincrease. R per-row Brier is a separate secondary gate on the same candidate. Report old_gates_pass, primary_pass and strict_new_gates_pass. No secondary failure causes another candidate or target selection. Epsilon is zero.

An infeasible numerical proposal, failed serialized point, unresolved gap, first-max tie rejection or failed machine metric is not generalized into whole-domain impossibility. Rejected cases retain the unchanged original parent. There is no live deployment or live rollback claim.

## Protected inputs and execution

Four protected files are required: each parent's baseline NPZ and selection JSON, totaling 2,604,915 bytes. Their full identities and expected metrics are in the frozen protocol. The historical qvi90 archive is not an input.

The current Colab router rejects explicit private inputs. Kaggle has a formal private-input-manifest channel with a byte-verifying mount guard; it must be planned and reviewed separately. Private arrays must not be embedded in public code or Git. No provider plan, upload or execute is performed by the source seal.

run_label_repair.py accepts --source-cache, --retained-inputs, --protocol-sha256, --output and --private-output. It refuses existing output roots and overlapping source/input/output paths. Use the pinned numeric environment, one CPU affinity and thread limits of one. The root dispatch owns the actual unique request after publication and review.

Optional HIA validation is separate, fixed and post-candidate only. It does not select candidates or alter these scientific gates.
