# Diagnosis-to-repair: nine public checkpoint numerical replay

This is one preregistered numerical comparison of seven released repair methods on all nine historical US1 checkpoints from [From Diagnosis to Repair](https://arxiv.org/abs/2612.14947). It does not replay GPT/editor sessions or retrain source networks. The source repository is [FabSchmeiss/FromDiagnosisToRepair](https://github.com/FabSchmeiss/FromDiagnosisToRepair), pinned to commit 76a4b00513e4d1abb55794efd6617ce3dbd22168. The original code is licensed under Apache-2.0; UPSTREAM_LICENSE.txt preserves that license. Original downloaded modules are retained unchanged in the evidence.

## Comparison and data

Three MNIST and six Fashion-MNIST historical source models use the original repair/validation split manifests. Repair contains 200 images, 20 per class. There are 5,979 MNIST and 5,980 Fashion validation images and 10,000 official test images per dataset. The diagnosed row is the smallest-index class with the lowest repair recall. Historical target metadata is never used to diagnose a row.

The fixed arms are all-head analytical full strength, one-row analytical full strength, one-row analytical damped, all-head Adam, one-row Adam, one-row QP full strength, and one-row QP damped. Analytical-all and Adam-all may change only 320 F32 classifier weights; the five row arms may change only the same diagnosed 32-word row. All biases and encoder tensors remain byte-identical. Adam is a matched readout control, not end-to-end retraining.

Every candidate selection uses repair/validation only: strictly positive balanced-accuracy gain, no class recall loss greater than 0.02, then greatest balanced accuracy, smallest F64 norm of the decoded F32 weight difference, and earlier fixed menu order. Failure to find a valid candidate retains the source. All nine cases and seven methods are sealed before any test forward. Official historical test data are not a fresh or unpublished holdout.

## Physical model and quality checks

Each unique chosen head is stored in a complete checkpoint, reloaded, and checked tensor by tensor. On test data the full selected model actually runs. A temporary features hook compares its actual internal H bytewise with the original model's same-batch features; full logits are also checked against the cached-head path. Neither check adds another encoder call. Test CE, sum-class Brier, balanced accuracy, per-class retention, lost original-correct and repaired original-wrong counts are retained alongside logits.

The 4,000 fixed class-stratified paired bootstrap draws use common image outcomes across all arms and seeds within each dataset. Intervals are pointwise and conditional on these nine fixed historical models. They neither estimate fresh-agent/fresh-task uncertainty nor select edits.

## Runtime and bounded work

The actual separate Colab metadata preflight completed and its runtime was released. Its environment.json has SHA-256 935f6e7abcbe59dd4f4d38bea3f98cd0038abd8a8366cd0dcfffb2c626b3c149: Python 3.13.18, NumPy 2.4.6, SciPy 1.16.3 and Torch 2.14.1+cpu. This replay pins those versions and performs zero package installations. It uses the supported 600-second CPU profile with a 32-MiB file limit. Raw IDX data are hash-checked after bounded in-memory decompression and never written uncompressed. Evidence is four archives of at most 16 MiB each; no raw images are exported.

There is one 180-second public-input setup budget and one 360-second numerical child budget. The child inherits the provider-owned process group so provider cancellation includes it. There are no child-created subprocesses or automatic retries. Fixed maxima are 72,000 Adam steps, 18 ridge solves, 18 pseudoinverses, 9 QP calls with at most 750 iterations each, 72 unique test model artifacts, 720 full test batches, 1,000,000 encoder rows, and 8,000,000 head rows. A timeout or partial attempt remains incomplete. Missing detailed receipts do not prove zero work.

QP uses the author's analytic objective/Jacobian and SLSQP, not neural backpropagation. It is not correct to call the whole procedure derivative-free. The paper's declared numerical tolerances are preserved for its own QP comparator and do not weaken any Hepta exact-retention gate.

## Source and reproduction limits

The released methods.py is unchanged and validates its direct directions against the released portable baselines.py. The portable baseline identity differs from the historical manifest and is disclosed. The historical panel.py is absent from the release; this controller follows released configuration and methods. It does not claim to reproduce the later rounded-ranking, fresh-network or random-control panels. Only the exact reviewed MLP32 AST class is loaded from the training module. Manual IDX decoding matches float32 division by 255.

Two Torch intra-op threads are used consistently with the unmodified baseline module, with one CPU in affinity and one inter-op thread. The author's historical Adam metadata used four threads. Timing is therefore a newly measured replay timing, not historical timing reproduction. Feature extraction, common direction/QP generation, additional validation and full-model test costs are reported separately; shared generation and cache costs must not be summed as independent work.

PROTOCOL.json and SOURCE_SEAL.json bind the reviewed source before execution. The first peer review identified H1 (actual hidden-output evidence), M1 (completion-marker semantics), and E1 (the real Colab file limit); all three are addressed in this revision. Old draft source was never executed. A second narrow review and zero-numeric AST check precede the sole science dispatch.
