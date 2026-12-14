# Weight-space programming: primary-source research notes

Research cutoff: 2026-12-13, user-local date. These are research notes for integration, not claims of Hepta checkpoint improvement.

## Most relevant recent primary sources

| Work | Verified version/date | Evidence and limits | Official artifacts |
|---|---|---|---|
| [Sparks of Weight-Space Programming](https://rikiyat.github.io/blog/weight-space-programming/) | Blog 2026-11-02; response added 11-12 | Frontier editor reads/writes weights. The Qwen gain mainly repairs looping; the Gemma follow-up did not establish new mathematical ability. Weight-only sycophancy identification failed until attention observations were allowed. The authors describe WSP as a concept, not a universal algorithm. | [Logs](https://github.com/RikiyaT/lm_understand-logs); [edited model](https://huggingface.co/RikiyaT/Qwen3.5-0.8B-weight-space-programming) |
| [WeightCode](https://arxiv.org/abs/2611.25476) | v2, 2026-11-26 | A frozen LLM writes a reusable program p(W,I), preserving architecture. Programs recompute edits in each checkpoint's coordinates. Successful rule installation and image robustness do not establish arbitrary capability acquisition: additional tasks fail. Retention and hidden evaluation matter. | [Code](https://github.com/Gen-Verse/WeightCode); [artifacts](https://huggingface.co/datasets/Boom5426/WeightCode) |
| [WSP Writes In-Context Learning and Matches Fine-Tuning](https://arxiv.org/abs/2611.26841) | v2, 2026-11-23 | Editors frequently convert the few-shot minus zero-shot hidden-state shift into a persistent task vector, sometimes through near-silent MLP units. Accuracy can match ICL/finetuning on the tested tasks, but wording changes expose brittleness. Unfinished runs and editor differences affect the comparison. | [Code and records](https://github.com/y3nk0/weight-space-programming-study) |
| [FWSP: Do We Really Need an LLM for WSP?](https://arxiv.org/abs/2611.34612) | v4, 2026-12-07 | Separates planning from analytic compilation using clipping/rescaling, subspace editing, moment calibration, and regularized linear solves. Retention protection is local to a chosen representation subspace or covariance, not a proof of global behavioral preservation. Gradient-free fitting still uses observations and optimization. | Paper names `https://github.com/synsis/weight_space_programming`, but GitHub API returned 404 and web retrieval failed during this check. Code availability unverified. |
| [From Diagnosis to Repair](https://arxiv.org/abs/2612.14947) | v1, 2026-12-09 | Tests genuine parameter faults and training deficiencies on MNIST/Fashion-MNIST. Of 147 accepted repairs, 146 affect output layers; withholding bias edits makes targeted finetuning competitive. Strong evidence to include simple calibration, numerical repair and localized gradient controls. | [Code/checkpoints/records](https://github.com/FabSchmeiss/FromDiagnosisToRepair) |
| [Edits Without Abilities](https://arxiv.org/abs/2611.39858) | v1, 2026-11-29 | Twelve VLM editing runs expose the gap between changing output behavior and acquiring perception. Teacher-forced development checks can overestimate improvement, and proxy objectives can reduce private-test quality. | Paper reports harness, split and transcript release; not downloaded here. |
| [UnWSP](https://arxiv.org/abs/2612.16657) | v1, 2026-12-10 | An editor/tester loop improves concept-erasure plus retention compared with no-feedback attempts. Lexical shortcuts and larger-edit collateral damage remain important. Useful architecture precedent for feedback, alternative hypotheses and preservation evaluation; not a Hepta validation. | [Full paper](https://arxiv.org/html/2612.16657v1) |
| [DriveSurgeon](https://arxiv.org/abs/2612.16385) | v1, 2026-12-10 | Closed-loop policy repair uses small closed-form edits and ordinary-behavior retention. An editor that sees only the failing scenario can worsen ordinary driving substantially. This supports NDU-wide acceptance criteria rather than local operator scores. | [Official code](https://github.com/lzrbit/DriveSurgeon); [artifacts](https://huggingface.co/datasets/lzrbit/DriveSurgeon) |
| [Program-as-Weights](https://arxiv.org/abs/2607.02512) | Original 2026-07-02; NeurIPS 2026 project | A trained compiler generates parameter-efficient programs for a fixed interpreter. New function compilation can avoid task-specific gradients, while the compiler itself was trained. It is not an off-the-shelf LLM editing arbitrary Hepta weights. | [Compiler](https://github.com/programasweights/compiler); [project](https://programasweights.com/research/) |
| [Interpretable WSP](https://arxiv.org/abs/2611.18114) | v1, 2026-11-13 | Explicitly programs interpretable features/weights and iterates on scores, including neural encoding models. Its scientific use emphasizes readable mechanisms and discovering confounds. It does not establish successful editing of an arbitrary recurrent trading model. | [Code and logs](https://github.com/csinva/weight-space-programming-autoresearch) |

REA is [Reverse Engineer Anything](https://github.com/morluto/rea), an agent-facing inspection/evidence workflow, not a neural editing algorithm. The initially surfaced `wsl-github/Reverse-Engineer-Anything` repository is a fork. The transferable idea is bounded inspect/trace/evidence/follow-up tooling; no binary exploitation is relevant to this work.

## Reproduction priorities and evidence categories

1. Replay a published weight program and compare its output and held-out scores with the paper. This tests artifact reproducibility, not a new LLM's ability to discover the program.
2. Re-run an editor from the original information budget. This tests strategy discovery; it requires additional model access, prompts and independent scoring.
3. Apply a method to a real frozen Hepta checkpoint. This requires exact preprocessing, task configuration, temporal splits and a validated evaluator.
4. Promote a Hepta edit only after retention, cost, regime and rollout checks. A mathematical or planted-fault fixture is insufficient evidence for promotion.

The completed replay is official WeightCode SCAN. The public runner checked network, program, data and final-checkpoint hashes. Command: `uv run weightcode reproduce scan`. It is distinct from the repository's toy walkthrough. Pinned commit: `297c24db4b63c09a78d3552ac5f90865eaf95c9a`. The independently executed result was 2,563/2,568 new commands and 996/1,000 old commands, matching the published child bit for bit, with 257 changed scalar values. The full execution and supplemental diagnostics are separate evidence artifacts.

### Counterevidence against universal superiority to training

[WeightCode, section 4.1 and Table 2](https://arxiv.org/html/2611.25476v2) reports grammar-generated fine-tuning at 99.6% for jump versus the edit's 99.8%, changing 152,718 parameters. On around-right, that training reference reaches 100.0% with -0.1 points old-task change; the edit reaches 89.6% with -0.3. These are paper-reported results, not our reruns. A successful sparse repair therefore does not justify abandoning training generally.

[DriveSurgeon](https://arxiv.org/html/2612.16385v1) reports 132/141 ordinary-route successes in its first edited-policy run; its no-reproducible-regression wording relies on reruns. CARLA configurations were developed sequentially with multiple simultaneous changes. Some MetaDrive retention thresholds referenced earlier test-pool outcomes. Its external broker and closed-loop tests are useful designs, while the reported configurations are not a clean factorial causal estimate.

## Cost accounting

The original Qwen experiment used 50 budgeted *batch requests*, not 50 individual examples or single-token forwards. The official exp8 README records 158 turns, 80 Python runs and 20.3 wall-clock hours for the 50-pass run, including 4.7 hours of service unavailability. Each generation request could contain hundreds of sequences; token budgets reached 32,768. Therefore report editor tokens, calibration examples/tokens, retry/failure time, evaluation cost, and total wall/CPU/GPU time. Replaying a known patch excludes the original search cost and must be labeled accordingly.

Reference: [official exp8 protocol](https://github.com/RikiyaT/lm_understand-logs/blob/main/exp8_math/README.md). It also records 131,072 touched scalar locations but 130,188 actual BF16 value changes after rounding. Sparse support and update rank are different measurements.

## Suggested analytic backend for Hepta (proposal, not an observed repair)

Use the LLM for hypotheses and semantic targets; make the numerical edits deterministic and inspectable. Every candidate should contain a frozen base identity, tensor-name/shape/dtype checks, allowed support, source evidence, calibration split identity, budget, proposed mechanism and rollback data.

For a linear block with column activations X and desired residual R, one useful *data-dependent, zero-backprop* edit is the unique minimizer of

\[
\|\Delta W X-R\|_F^2+\alpha\|\Delta W K\|_F^2+\lambda\|\Delta W\|_F^2,
\]

where K contains preservation examples and lambda>0. Setting the derivative of this quadratic to zero gives

\[
\Delta W=R X^T(XX^T+\alpha KK^T+\lambda I)^{-1}.
\]

Compute with a stable linear solve, not an explicit inverse. This is ordinary constrained numerical fitting without backpropagation; it must not be described as zero-data reasoning or as satisfying the narrower WeightCode protocol that excludes label-target solvers.

For exact preservation of a chosen retained linear subspace, take an orthonormal basis V for its complement, write delta W=B V^T, and solve in V coordinates. Then delta W times every retained vector is exactly zero in exact arithmetic. This only protects the declared subspace at that layer; it does not prove unchanged recurrence, unseen states or downstream NDU value. Ill-conditioning, rounding, quantization and altered upstream representations require empirical checks.

### Where each Hepta component needs different evidence

- **State representation:** compare paired states that should imply different actions and check whether the current representation distinguishes them. A readout edit cannot distinguish states mapped to the same vector. Feature-span failure is evidence to change representation or use focused training.
- **First-Passage/Reset:** separate parameter error from event-order, crossing detection, time-unit and reset-implementation errors. Editing numbers cannot in general correct a missing reset branch. Test pathwise crossings and post-reset evolution, not only marginal operator accuracy.
- **Call/Put:** test dual-channel sign, scale and symmetry using matched perturbations; isolate readout calibration from deeper representation effects. The intended symmetry must come from the actual model definition.
- **Belief:** evaluate calibration and state-transition consistency before targeting confidence. Increased confidence without proper scoring improvement is not a repair.
- **Continuation Q:** test Bellman residual and policy ranking on independent trajectories. Under a fixed discounted contraction, a small sup-norm residual gives a value-error bound; the bound does not automatically survive policy-induced distribution shift.
- **NDU value:** selection must jointly consider realized objective, retained regimes, stability, action/risk constraints and compute cost. Local fit improvement alone does not certify global reward improvement.

### Essential comparisons

Frozen base; no-op transaction; same-support/matched-norm random edit; simple output calibration; analytic targeted edit; LLM-planned analytic edit; localized gradient update with matched examples/search budget; full continuation training when feasible. Predeclare component-only and combined edits so held-out evaluation is not repeatedly used to choose new patches.

For temporal trading data, preserve time order and report costs/slippage and action turnover; use paired trajectory-level comparisons and dependence-aware uncertainty. A positive point estimate on a reused validation period is not evidence of a stable out-of-sample gain. Include abstentions and failed candidates in method reliability and cost accounting.

