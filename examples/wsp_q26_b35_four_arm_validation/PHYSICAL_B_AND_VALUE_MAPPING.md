# Physical B mapping and four-arm semantics

This document is a source-only derivation for a future frozen experiment. No new checkpoint has been constructed and no model, LP or value experiment has run.

## The B certificate maps to one physical row

The frozen `joint_deploy.py` has SHA-256 `c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26`. Its original complete predict computes

```python
out = w2 @ tanh(w1 @ concatenate([pub, mass, bank]) + b1) + b2
p = sigmoid(out[3])
q = [0, out[0], out[1], out[2], 1 - 2*p, 2*p - 1]
```

The frozen `run_head_edit.py` has SHA-256 `fe0681ef732b660db0b195bda21cf9ab40b0d6cd8b7fe0c69ade7b9e67198b6f`. Its `head` concatenates each w2 row and its bias. WSP35 extracted exactly `w2[3]` followed by `b2[3]`, and each fixed H row is the same 48 hidden activations followed by positive binary64 one.

Therefore the 49 stored words in WSP35's returned beta map directly to 48 entries of `network.w2[3]` and `network.b2[3]`. There is no missing gain, sign flip, or optimizer state in this mapping. No rescaling is authorized. WSP35's unit-box normalization is a capacity convention, not a promise of a small edit.

This is the algebraic/source correspondence. The next experiment must still serialize the artifact, reload it, compare every prescribed word, and invoke the original complete predict. It must not replace that execution with H times a newly assembled head.

## Why two new forwards are needed

B has no path back into `represent`: its mass tables, public features and bank do not read w2 or b2. Consequently an edit limited to this output row leaves the source-defined H unchanged. The future experiment will audit that claim from each complete predict's returned mass and bank using the original W1 operation and compare the resulting H words to WSP30. This audit is not a capture of predict's internal temporary.

The two new artifacts use either original Q or the already fixed Q26 rows. In exact arithmetic they have identical B logits and terminal scores; their continuation scores differ only by the pre-existing Q26 edit. Complete machine execution must verify those word identities separately.

## Original caches contain actual complete-predict scores

WSP30 called the unchanged `guard_weight_compile.prepare_world`. That source sets `actual_scores` from `policy.predict(public,state)["q"]` and returns them as `base_scores`; its hidden audit is a separate original arithmetic expression. The WSP30 NPZ `scores` field stores those actual scores. They are not the alternate augmented-affine `frozen_scores`.

WSP32's `complete_forward.validate` called the original candidate predict once per each of the same 1,004 states, saved the returned six score words and the independent H audit, and verified current profile and all source/word bindings. Reuse requires its complete archive, manifest, coordinate order, candidate checkpoint, score hashes, H hashes and profile chain. A cache failure is a failure of the new attempt, not permission to rerun baseline or change the snapshot.

## Terminal signs do not determine policy value

Although a positive B logit prefers submit action 5 to action 4, its sigmoid magnitude changes both terminal scores relative to STOP and continuation actions 1–3. Maximizing an affine signed margin is not optimizing belief calibration or full policy utility. A B-only change can cause a different mixture of waiting, reading, repairing and submitting; adding the existing Q26 rows can change those decisions again.

The four fixed arms A, Q26, B35 and Q26+B35 therefore measure the two main effects and their interaction without a scale search. All four use the same state graphs under both previously frozen laws. The 73 opposite strict labels across laws remain an information/law-coupling obstruction, not a reason to call either B-only capacity or complete NDU infeasible.

## Fees, raw weights and normalized probabilities are distinct

The frozen `fresh_law_audit.law_graph` computes the stored fee with the original floating subtraction `after["charges"] - state["charges"]`. For the exact values represented by those stored words,

```text
F(fee) = F(C_child) - F(C_parent) + eta
eta = F(fee) - (F(C_child) - F(C_parent)).
```

The next experiment records eta rather than silently equating a rounded subtraction with an exact telescoping charge difference.

Likewise, raw stored binary64 transition words need not sum to one as exact rationals. The original float64 DAG calculation, an exact calculation using those literal raw weights, and exact Bellman values on the frozen row-normalized point-law graph must be reported separately. Only the normalized graph supports exact probability occupancy and terminal mass one.

For each arm and law, root reachability is computed under that same candidate policy. The exact normalized root delta is verified by the finite-DAG performance-difference identity using candidate occupancy and baseline-relative Bellman advantages. Fixed-law expected terminal reward and expected costs are retained. This is the frozen finite-graph objective; no claim about full general NDU or realized trading profit follows automatically.

## Comparable calibration without inventing cached belief

Neither baseline nor Q26 cached score arrays store the original predict-returned belief word. Recovering `(q5+1)/2` need not reconstruct that historical word exactly, because q5 already contains rounding. For all four arms, the common calibration metric is therefore explicitly defined as the score-implied rational probability `(F(q5)+1)/2`, compared with each frozen posterior.

New B-arm predict-returned belief and its difference from score-implied belief are reported separately. They are not used to give the new arms a different primary calibration definition. All-state, fixed-baseline-occupancy and own-occupancy weightings are named separately so policy selection does not conceal calibration changes.

## Metric amendment before actual execution

The original preparation called (p-y)^2 a Brier metric. That expression is the squared error against the soft posterior target. For a future binary outcome Y with conditional law Bernoulli(y), the expected single-class Brier score is (p-y)^2 + y(1-y). A two-class sum convention is twice this value. The v2 implementation retains the old field names as explicitly labeled compatibility aliases for soft-target squared error and reports expected Bernoulli Brier separately.

Both p and y must lie in [0,1]. All-state, root, fixed-baseline-occupancy and own-policy-occupancy expected Brier use their named weights. The y(1-y) term cancels only in arm differences using the same weights. Own occupancy changes with policy, so its variance term must be retained. New predict-returned p remains a separate secondary metric, with both loss definitions. No prediction, action, candidate word or scientific budget changes.
