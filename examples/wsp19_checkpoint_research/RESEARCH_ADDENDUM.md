# Additional primary-source checks

Checked on the user's local date 2026-12-13. Paper numbers below are author-reported unless explicitly linked to our executed records. No experiment in this addendum is counted as a new reproduction.

## Rule-generated SCAN training is not an input-disjoint baseline

The original WeightCode paper's Table 2 reports 99.6% for grammar-generated jump training and 100% for around-right, versus 99.8% and 89.6% for its weight programs. The paragraph immediately after that table says that its generated training commands include some test commands. Therefore the paper calls this a **rule-to-data reference**, not a held-out supervised baseline. This qualification applies whenever the accompanying SCAN report mentions these two paper-reported numbers. They show that another use of task rules can produce effective weights, but they are not a controlled estimate of out-of-input generalization versus WSP.

Our own fixed 65/193-example Adam diagnostics did explicitly exclude all final command strings. Conversely, our inspection of the published editing program found unlabeled grammar probes containing all 1,000 old final inputs and 299 new final inputs. These are different forms and amounts of exposure. Neither comparison justifies a blanket claim that editing or training is universally superior.

Source: [WeightCode v2, Appendix A.2 and Table 2](https://arxiv.org/html/2611.25476v2).

## Program removal must account for dependent successors

[NeuralOS, 2026-12-07](https://arxiv.org/abs/2612.11933) defines correct removal by comparison with a fresh installation of the surviving requests. A later weight program can read parameters changed by an earlier one even when their write locations do not overlap. Its stale output cannot generally be retained when the predecessor is removed. The authors report deterministic replay matching independent fresh installation in 23 lifecycle and 60 two-program removals. We checked the primary abstract; official code and full experiment artifacts were not retrieved in this session.

The design consequence for this project is precise: reversing the latest patch using stored original bits is a different operation from removing an earlier program. A future persistent host must restore a trusted prefix, recompute dependent surviving requests with their original code, evidence and numerical profile, rerun admission, and verify the resulting state. The HIA patch primitive is not by itself an implementation of that multi-program lifecycle.

## Verification precedent and model scope

[Weight-Space Programming of Policies and Their Verification via Model Checking](https://arxiv.org/html/2611.11604v1), published 2026-11-08, combines generated network parameters with Storm/COOL-MC checks of PCTL requirements. It explicitly observes that an action-dataset repair can improve accuracy while breaking a temporal requirement. Its source is [LAVA-LAB/COOL-MC, wsp_verified](https://github.com/LAVA-LAB/COOL-MC/tree/wsp_verified). We did not rerun its LLM sessions or Storm experiments.

Our conditional interval guard follows the established policy-improvement argument under a supplied finite decision model. It is not presented as a new general verification theorem. Its separate contribution here is applying a transparent exact reference guard to the recovered fit53 state graphs, checking model containment for two known laws, and testing the gap between a selected action table and realizable neural weights.

## Fault recovery can exploit numerical artifacts

[Weight Space Programming for Vision Language Model Repair v2](https://arxiv.org/abs/2611.23615), revised 2026-11-19, shows that planted FP32 faults in originally lower-precision weights can leave low-bit cues. Removing those cues leaves task behavior nearly unchanged but can substantially impair an agent's repair. Accordingly, any later Hepta planted-fault benchmark must include stored-dtype rounding controls and distinguish artificial corruption recovery from naturally learned representation defects. Merely locating unusual low bits is not evidence of semantic understanding.

## Learning and editing can be complementary

[ALTER: Learn, Then Edit](https://arxiv.org/abs/2612.16706), published 2026-12-10, first uses LoRA gradient training for a new VLA task, then uses a gradient-free editor to reduce forgetting. This is relevant to an NDU controller that chooses between direct recalibration, structural repair and targeted training. It is not evidence that new-task acquisition always needs no training.

[WeightLoop](https://arxiv.org/abs/2611.07319) and its [official repository](https://github.com/limengran98/WeightLoop) use measured feedback to fit reusable update programs. The released summaries can be replayed without recreating the original scientific fits; the latter need the original datasets, partitions and pretrained predictors. We use it as an architectural precedent for evidence-driven repeated updates, not as another reproduction completed here.

## Programmable representations, construction and self-editing

A later search in this session checked the following additional primary abstracts. These are **literature findings only**, not additional executed reproductions; the task distributions and evaluation budgets differ from Hepta.

| Work | Author-reported scope | Consequence for the proposed subsystem |
| --- | --- | --- |
| [CoreTab, submitted 2026-12-01](https://arxiv.org/abs/2612.01168) | LLM-engineered sparse ReLU predictors on 30 TabArena binary tasks; median 238 nonzero weights; same-architecture gradient training worse on 22 tasks under that study's controls | Semantic, sparse features are worth investigating when a dense frozen representation makes a desired edit unreachable. Its no-fitting construction contract is distinct from our supervised ridge/QP compilation. |
| [BioWSP, 2026-12-07](https://arxiv.org/abs/2612.10537) | Prescribed predictors constructed from task cards, no individual training examples, limited aggregate development feedback; 74 biomedical tasks and external-data checks | Domain knowledge can supply interpretable computations, but biological priors and task success cannot be transferred into a claim of financial predictive information. |
| [iWSP, 2026-11-13](https://arxiv.org/abs/2611.18114) | Explicit feature/weight programs for interpretable transformers and neural encoding models; reports an identified data confound | Record the meaning and units of added features, and investigate confounds before attributing improved loss to a repaired circuit. An LLM interpretability judgment is not a mathematical certificate. |
| [Weight-Space Programming Doesn't Need Transformers, 2026-11-17](https://arxiv.org/abs/2611.22055) | Agents given architecture freedom choose sparse associative representations; pretrained LLMs remain more accurate in the studied comparison | A structured analytic Hepta module can be a more natural compilation target than arbitrarily searching dense tensor coordinates. Architecture changes must be reported separately from a same-checkpoint weight-only edit. |
| [Language Models Can Rewrite Their Own Weights, 2026-11-16](https://arxiv.org/abs/2611.21885) | A 27B model uses graded answers and self-execution feedback; reports +6.6 points on 490 held-out problems; smaller tested models do not reproduce the success | Feedback, evaluation discipline and model scale matter. This is not evidence that any autonomous editor can safely improve any target, or that inference-only parameter inspection establishes causal understanding. |
| [WSP-Scope, 2026-11-06](https://arxiv.org/abs/2611.09382) | Sixteen trajectories on seven benchmarks; six retain original weights when improvements cannot be reliably validated | An unchanged model after rejection is a legitimate outcome. Reports should retain unsuccessful trajectories and cross-task regressions instead of counting only accepted edits. |

For Hepta, the resulting research direction is to make the edit support explicit: probability generators, event-state flags, calibrated terminal scores, continuation margins and objective units. A representation compiler may add a needed feature; a parameter editor may then solve for its readout. These are separate operations with separate invariants. Neither an exact local quadratic optimum nor an interpretable feature name establishes global NDU optimality or containment of the actual environment.

## Additional primary-source checks on 2026-12-13

The following are literature/source audits, not additional reproduced model-quality results.

- [Can Weight-Space Programming Misalign LLMs?](https://arxiv.org/abs/2612.15908): the primary arXiv record says submitted 9 December, despite an index listing it under 11 December. Its twelve searches demonstrate behavior changes but all also degrade a control condition. This supports measuring retained behavior and the intended objective separately; it does not show a trading improvement or a universal circuit understanding algorithm.
- [Edits Without Abilities](https://huggingface.co/blog/Misraj/edits-without-abilities), authors’ 2 December report: a separate-machine private evaluation distinguishes output/format changes from perception and documents proxy-metric optimization. This is relevant to interpreting Brier, classifier accuracy and policy return as different outcomes. No VLM checkpoint from that work was rerun here.
- [WSPBench](https://wspbench.com/), official benchmark source as retrieved: matched weights-plus-probes versus probes-only conditions are useful, but each selective-repair case offers 14 choices, including a no-op. Its small-controller multiple-choice repair rate cannot be treated as unrestricted discovery of arbitrary neural circuits. The reported GPT sessions and their API costs were not rerun here.
