# Actual R18 necessary-layer refusal

This directory contains the source and unchanged receipt from one actual private
HIA application, FP32 final-head evaluation, necessary budget refusal and native
restoration. It is an executed rejection example, not a full-profile admission or
a new model-quality experiment. The actual-budget m=1 candidate is a separate,
pending experiment; its native preview remains **UNRUN**.

## Observed result

The source contains 2,379 F32 parameters. The real `direct_m4_r128` candidate
changed 677 words, all within the authorized 768-word `model.scorer.3.A` tensor.
The header and the 1,611 words outside that tensor were protected. The native
guard accepted the byte-level private application, then the independently
approved validator recomputed the effective output-row norm from the current
private candidate snapshot. The host compared its exact scaled integer squared
norms against the configured 1/200 layer bound and rejected the candidate.

| Measurement | Observed |
| --- | --- |
| Relative L2 to the full configured-parent effective output row | 307.36590495910957 |
| Necessary per-layer limit | 0.005 |
| Necessary output-layer result | Rejected |
| Private native applications / restorations | 1 / 1 |
| Final private image and source-file SHA | Original source SHA |
| Global budget / quality comparison | Unmeasured; null |
| Candidate admissible / proposed / production admitted | false / false / false |
| Driver checks | 8 / 8 passed |

The denominator includes the real base output row and the actual configured-parent
LoRA factors, with F32 merge multiply/add before the exact dyadic norm calculation.
It is not the factor norm or an independently chosen denominator. A failed
necessary layer constraint suffices for refusal; it cannot establish the full
global constraint, quality, or any positive admission.

## Forward scope

The forward uses **four already-used training source hidden states**, with seven
class scores per state. The approved callback reconstructs those source hidden
states from the authenticated saved parent hidden states and saved source first
four coordinates, then runs the CPU NumPy FP32 eight-lane final head
`base(h) + B(Ah)`. It does not rerun the encoder or LayerNorm and uses no labels.

The recorded `source_max_abs_parity = 9.5367431640625e-7` is the maximum absolute
difference between this final-head source calculation and the source logits in
the authenticated saved snapshot. It is a **source-snapshot boundary comparison**,
not full-model exact replay, accuracy, trading return, or evidence that the
candidate improves the model. The candidate's finite logits are represented only
by their SHA-256 in the public receipt.

`actual_audit.json` is the unchanged executed receipt.
`scope.json` is a later interpretation bound to its hash; it adds no execution.
The receipt reports `global_budget_pass=null`, `goal_pass=null` and
`not_evaluated=["full_global_norm","quality"]`.

## Authenticated identities

| Input | SHA-256 |
| --- | --- |
| Source adapter | `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0` |
| Real R18 candidate | `e877c10853c07dd75aaa77b904c0ea2dc5a820ae6451aafaa29654dfba8c4dc4` |
| Configured parent adapter | `52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73` |
| Four-row training activation snapshot | `5488195934446041204128ac980b75dbe1a17e8a3133065b531cfc71674c9331` |
| Snapshot provenance audit | `b4a2972df203a8e0154be43440f951772d34c273bfc54e8296a9d14d5dd26341` |
| Raw F32 base output row | `d2379f15c1115b3c3b61def259e4f643982805204a08e215868ba7bc002a54da` |
| Executed receipt | `c9d22e7c7f002c58268cece0cb448d1d29500db5a0b8c51b18942760a9992303` |

The private weights and activation snapshot are not included in this directory.
The independently bound plan and trust JSON, validator and one-shot driver are
included. `run_demo.py` refuses to overwrite existing plan/trust/audit artifacts,
so reviewing these files does not silently repeat the experiment.

## Relationship to the runner

A full positive proposal requires all approved layer norms, the global norm,
the declared quality goal, successful private recovery and an unchanged source.
This demo uses the explicit negative-only receipt schema: it reports one
necessary layer that provably fails, leaves unmeasured results null, and cannot
propose a candidate even if a future partial receipt reports passing layers.
The 17-case host-boundary suite separately checks both a necessary veto and a
partial pass that must refuse acceptance. None of these results changes or
reruns the frozen 13-category tensor-preview qualification.
