# Native fixed-B whole-Q-family diagnostic

## Contract and result scope

This change adds a pure stdio research operation, `diagnose_neuron_charge244_fixed_b_q_family`, to the owned-parameter native crate. It does not register a new MCP tool, install a binary, publish a model, or activate a live pointer.

The request supplies three complete checkpoints: a **baseline** whose actual native policy defines the value floor, a **current** checkpoint whose Belief row is held fixed, and the independent **original budget anchor**. It also supplies one admitted stored DAG, a complete ordered state-ID list, and finite binary64 X85 rows. A domain-separated length-framed binding covers all three complete checkpoint hashes, the protected model identity, graph hash, state order, feature hash and row count. Neither H49, logits, score caches nor external value floors are accepted.

Full-model admission and protected semantics are the existing 244-word-family rules. Baseline and current must have identical complete trunks, including the 48 charge-column words. The original anchor may have a different admitted charge column. Both input models must meet the original anchor's exact head196 and separate structure48 budgets. The feature and graph bindings establish identity and integrity; they do not establish that supplied features were generated from authentic market histories or that a supplied law is the correct environment.

One native hidden evaluation supplies both heads. The unchanged sum49 product/reduction order and compatible sigmoid produce their complete native actions. The baseline policy embedded in the graph wire must equal the recomputed native baseline policy. The operation checks the numerical profile before any model work and again after the complete diagnostic.

## Fixed-B action-set theorem

At state s, let T={0,4,5} intersect the original legal mask. The admitted graph currently requires all three terminal actions. Let t_B(s) be their highest **actual finite native score**, with the same lowest-index tie rule as the full policy. The terminal scores are +0, 1-2b and 2b-1 as produced by the compatible primitive; ties are determined from these stored score words, not from a reconstructed probability or a symbolic sign assumption.

For every finite Q-only edit on the fixed trunk, features, Belief row, legal masks and dynamics, the non-Q scores remain identical. If its complete policy selects a terminal action other than t_B, then t_B either has a greater score or is an earlier equal-score action. Either contradicts the full first-index argmax. Therefore every such policy selects from

    A_B(s) = {all original legal actions 1,2,3} union {t_B(s)}.

This is a superset: it drops shared-Q147 representability, the original head ball, capacity restrictions and cross-state score-order constraints. STOP is included only when it is the actual terminal winner. In particular, a negative-payoff terminal winner cannot be replaced by a free STOP just because STOP has a better true payoff.

## Exact Bellman certificate

For any nonempty per-node subset of admitted legal actions, define U(s) as the maximum of their terminal payoffs or their stored nonnegative-edge continuation sums, computed in reverse topological order. The DAG admission already verifies one-tick acyclic edges, complete legal actions, finite dyadic data and nonnegative probabilities. Consequently, induction over the reverse order gives V_pi(s)<=U(s) for every contained deterministic policy. Randomized adapted choices are bounded too under the same fixed conditional transition law, since their conditional values are convex combinations of contained action values.

The kernel uses the existing checked 8192-bit integer value arithmetic for both policy evaluation and maximization. No floating value comparison, probability renormalization or numerical optimizer participates. Every allowed action is evaluated. All maximizing ties are returned; the witness policy uses the lowest maximizing index. The returned complete U values, allowed masks, optimal-tie masks and witness policy allow a separate reader to verify every Bellman row against the bound graph.

The upper is attained by its unrestricted per-node witness policy. That does **not** prove attainability by any shared neural Q head.

The conclusions are separated:

* U(root)<V_baseline(root): no finite Q-only policy can restore this root floor.
* U(root)=V_baseline(root): strict root improvement is impossible in this fixed-B family; neural attainability of equality remains unresolved.
* U(s)<V_baseline(s) at any state: the all-state baseline floor is impossible with only Q edits.
* A root certificate says nothing by itself about an all-state floor, and off-path floor violations do not make the original root objective impossible.

The current native policy is explicitly checked to lie within every A_B(s), and its exact policy values are checked to be at most U.

## Component-copy proposals and the original sphere

The optional proposals copy complete disjoint words: baseline Q147 with current B49, or current Q147 with baseline B49. They preserve all nonhead words, including signed zero and the full JSON structure/metadata semantics. Complete candidate serialization and readmission must reproduce the intended actual stored words.

Every proposal is charged against the **original anchor**, never a new local ball around current or baseline. If baseline head words equal the original anchor head words, the current displacement decomposes orthogonally as

    ||delta_head||^2 = ||delta_Q||^2 + ||delta_B||^2.

Each copied partial displacement is a subset and hence costs no more than the already admitted current edit. The fixed structure displacement is separately charged against its original anchor budget. All these quantities are computed as exact dyadics; no square-root approximation is used.

If the baseline is not the head anchor, this subset implication is not asserted. Each mixed candidate still gets its own exact budget audit; two individually feasible input models can have an infeasible mixed component.

A proposal has `quality_verified=false` and `accepted=false`. Its candidate hidden/head forward and policy-evaluation counters are zero. Materialization is not an executed rollback, a quality acceptance, or a production write. The actual native transaction must evaluate a chosen candidate before acceptance; failures must restore its session parent's complete original bytes under the existing transaction contract.

## Work and qualification boundaries

A successful diagnostic of n states performs n native hidden rows, 2n native head rows, two exact policy evaluations and one restricted exact Bellman maximization. The Bellman action count is the sum of allowed-mask cardinalities. Optional proposals create two private canonical models but do not invoke additional neural evaluations or DPs. There are no gradients, optimizer steps, sampled worlds or source-model mutations.

The owner retains its existing bounded input/output contract. Oversized evidence, invalid bindings, nonfinite values, incompatible numeric controls, impossible graph masks, budget failures, or an oversized report reject the operation. Resource interruption is an operational failure, not a successful no-go certificate.

Manufactured qualification covers an exhaustive small-policy maximum with exact ties; omitted losing STOP; minimum-subnormal and zero edges; an actual wrong-terminal root no-go; distinct root/all-state conclusions; native half-belief first-index ties; exact signed-zero component copies; original-anchor versus session-parent distinction; infeasible mixed components from two feasible nonanchor models; and refusal of detached hidden caches, state order, baseline policies, changed trunks and overbudget input models.

No original 455-state case or new-world experiment has yet been executed by this new source. Previous Python evidence remains a separate source-bound result. This implementation does not claim statistical generalization or a model-family global optimum beyond the explicitly relaxed fixed-B action sets.

