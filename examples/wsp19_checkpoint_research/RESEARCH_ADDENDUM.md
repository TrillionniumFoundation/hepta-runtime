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
