# Finite NDU weight planning: admissible policy bounds before edits

Status: mathematical design; no new policy, checkpoint, feature, DP, LP, rollout or native invocation. This is a bounded-scope way to connect a weight editor to a global control objective. It is not a claim that the current runtime implements the full algorithm or that arbitrary neural control has become tractable.

## 1. Objects that must remain fixed

Let t=0,...,T be a finite horizon, S_t finite states and A_t(s) finite actions. Time, remaining budget, relevant reset history and any sufficient belief statistic must be in the state. For each of finitely many environment laws g, freeze the reward r_g,t(s,a), terminal utility u_g(s), and a probability kernel P_g,t(s'|s,a). The same law g applies throughout a rollout. The kernels and rewards in this theorem do not depend on edited weights.

Let affine scores be z_theta(s,a)=f(s,a)^T theta+c(s,a), with frozen rational features. The policy is the first index attaining the maximum score. Let D be a specified weight domain, including the physical support and radius and all intended quality constraints. An unproved or approximated quality condition must not be silently equated with D. No assumption is made that all of D is convex.

For a fixed policy, V_g,t is the ordinary finite-horizon recurrence. The objective below is either a predeclared nonnegative weighted sum of its initial values or the minimum across the fixed laws. These are monotone coordinatewise in the value vector. An arbitrary mean-minus-variance or nonmonotone NDU objective needs a separately proved upper envelope; it is not covered simply by renaming this objective.

This theorem does not cover an editor that changes the evaluation kernel via Belief, modifies the reward definition, uses continuous position sizing without an accompanying bound, or changes the state encoder. Those require additional parameter-dependent transition/reward/state bounds.

## 2. The policy cells are exact linear regions

For chosen action a at state s, first-index argmax requires

- z_theta(s,a)-z_theta(s,b) >= 0 for b>a;
- z_theta(s,a)-z_theta(s,b) > 0 for b<a.

A complete action assignment therefore defines a polyhedron with some strict faces, intersected with D. It does not need gradient training. Every parameter vector belongs to exactly one such first-index cell. Different cells may have the same value; many states may be unreachable from a specified start distribution.

For a given full or partial assignment with rational affine data and a compact rational box, strict linear feasibility must not be replaced by an arbitrary epsilon. One exact formulation adds a shared t with 0<=t<=1 and maximizes t, requiring all strict margins to be at least t and the weak margins to remain nonnegative. Where strict rows exist, positive optimum is equivalent to existence of a point satisfying all finitely many strict rows. With no strict rows, ordinary closed feasibility suffices. A floating solver result still needs exact primal or dual verification.

This decides only the linear cell constraints. Necessary CE/Brier outer cuts can safely exclude a cell; their feasibility does not prove that the original quality domain intersects it. A leaf whose quality feasibility is unresolved remains unresolved.

## 3. Bellman relaxation is a valid node upper bound

At a search node N, let B_N,t(s) be the remaining allowed actions at each state. The node covers only policies selecting from these sets, and any additional weight constraints can only reduce that set. For each frozen law define

U_g,T(s)=u_g(s),

U_g,t(s)=max over a in B_N,t(s) of
[r_g,t(s,a)+sum_s' P_g,t(s'|s,a) U_g,t+1(s')].

Backward induction proves V_g,t^pi(s)<=U_g,t(s) for every policy represented by the node. At the terminal time equality holds. If it holds at t+1, nonnegative transition probabilities preserve the inequality at t; taking the maximum includes the policy's chosen action. No assumption that the per-state maximizing actions are jointly realizable by one theta is used.

For nonnegative fixed weights w_g, sum_g w_g U_g,0 is an upper bound on the corresponding weighted objective. For the common-policy robust objective min_g V_g,0, min_g U_g,0 is also an upper bound. Each law's optimistic DP may choose a different policy; that makes the relaxation looser, not invalid.

This is not a rectangular adversary. We do not choose a different environment law independently at each state. Candidate lower bounds are always evaluated using the same candidate policy under each original whole-rollout law.

If the acceptance rule requires every protected state's value under each law to exceed a fixed floor L_g,t(s), a node can be rejected when any certified U_g,t(s)<L_g,t(s). This is a global impossibility result for that node under the stated domain and laws, rather than a poor result from one trial vector.

## 4. Incumbent, branching and a trustworthy stopping statement

An incumbent consists of a concrete parameter artifact, a verified quality gate, its exact policy, and a certified objective lower bound. The unchanged parent is an incumbent only if it satisfies every frozen requirement, including any fixed target-repair condition. A parent that fails E must not be counted as a feasible incumbent for the E-constrained problem.

Partition a node by the possible action at one unresolved state. The first-index cell conditions make the children disjoint and cover the parent. For each child:

1. Apply verified infeasibility certificates from an outer relaxation of its weight and quality constraints.
2. Compute or reuse a valid Bellman upper bound with its remaining actions.
3. In optimization mode, prune only when that upper bound is at most a verified incumbent lower bound.
4. Otherwise retain the node, or obtain one candidate from a fixed, budgeted weight planner and verify the actual artifact. Finding a candidate inside a partial node updates the incumbent; it does not close or remove that node without a separate bound or emptiness certificate.

Optimization and threshold decision are separate modes. In threshold mode, a node whose upper bound is below a required objective threshold tau cannot meet that threshold and can leave the threshold-search queue. Its upper bound must nevertheless remain in the overall optimization-gap record. Threshold rejection does not prove that an incumbent is optimal unless that pruning bound is also at most the incumbent's certified lower bound. For example, incumbent value 0, another feasible cell value and upper bound 1/2, and threshold 1 permit threshold rejection but do not make the incumbent optimal.

The overall certified upper bound is the maximum of the incumbent's own objective upper bound and every unresolved or merely threshold-rejected node upper bound. The nonnegative difference max(0, overall_upper-incumbent_lower) is a proved upper bound on J_star-J(incumbent), not generally its exact value. If no feasible incumbent exists, report that fact and the available global upper bound without inventing a finite incumbent gap. An exact incumbent value is both its lower and upper bound; an interval-valued incumbent must retain both endpoints. If all cells are verified empty or optimization-pruned and that total gap is zero, the incumbent is globally optimal for the stated ideal domain and laws. If every cell is empty or threshold-rejected below tau, the valid result is that the threshold is unattainable. Quality uncertainty, arithmetic uncertainty or resource exhaustion leaves a bound gap and UNRESOLVED. No empty search queue alone establishes optimality.

There are finitely many action assignments, but that alone does not provide a practical runtime bound or an exact nonlinear feasibility oracle. In particular, transcendental CE/Brier equality cases can remain unresolved by interval arithmetic. The proposed implementation must have explicit node, DP, LP, candidate and time budgets. It exits at its finite budget and retains every unresolved node.

## 5. Why this addresses the weight/control mismatch

An unconstrained DP can select excellent actions that no shared readout head can realize. A least-squares readout can fit Q values while changing costly actions at the wrong states. The node upper bound and exact cell constraints address these two failures separately:

- DP estimates the best control value available from an action set under frozen dynamics.
- The weight feasibility problem determines whether one shared parameter vector can choose the required actions while respecting the original support, box and quality constraints.

The earlier full enumeration of one Belief ray illustrates the same policy-partition idea in one dimension, but it is not automatically an instance of the rational-affine LP formulation here. That ray's tanh boundaries involve logarithmic constants; using fixed Q to obtain affine guards still requires proved enclosures for those constants. Joint Q/Belief changes need a new derivation. Its zero strict-feasible gain does not exclude other directions. The full-90-dimensional CE/Brier outer-certificate work is a potential weight-feasibility subroutine, not yet this global planner.

A local analytic operator being exact does not prove that the state is Markov-sufficient or that the frozen law is correct. Conflicting optimal labels under indistinguishable observations may prevent simultaneous realization regardless of optimizer strength. A global upper certificate is conditional on those stated objects.

## 6. Certified arithmetic and actual machine behavior

A finite native DP with a proved error envelope may be used by adding its worst-case arithmetic error to every upper bound and subtracting it from every incumbent lower bound. Its existing width, clipping, horizon and reward assumptions must be preserved. A hash of a DP result is an identity check, not a numerical error proof.

The currently qualified wsp_ndu_q32_native kernel is specifically a single clipped path recurrence, with one discounted successor value per event. Its bound of (n-k)*2^-33 is relative to that same stored-input clipped path. It does not implement a branching stochastic Bellman sum or an action maximum and its own MATH_NOTES explicitly does not extend the bound to fixed-law global value. No part of this design reuses that path bound as a general DP bound. A branching implementation needs separate transition normalization, accumulated product/sum error, overflow, projection and max proofs. In particular, clipping every partial successor sum can change the intended operator and is not an interchangeable implementation.

Real-affine policy cells are not automatically the cells of rounded BLAS or a full F64 network. A proposed actual candidate must be reloaded and evaluated through the original full-model path with the intended features. To call the search globally complete for machine behavior, the node cover must include every actual rounded action over its domain, for example through a uniform proved logit-error envelope. That envelope has not been established in this project.

Likewise, if utility is estimated from sampled trajectories rather than exact frozen kernels, statistically valid bounds and their adaptive/multiple-comparison accounting are needed. None are supplied by the deterministic theorem alone.

## 7. An HIA implementation boundary

The narrow native target is an independent verifier for signed action margins, immutable model/feature/law identities, bounded Bellman recurrences, node upper/lower bounds, and reversible parameter byte patches. A solver or agent may propose a plan; acceptance depends on the native proof and original quality gates. Complete native search, an exact conic solver, global machine-rounding coverage, and general state/Belief edits remain separate implementation work.

Useful outputs are a verified improved artifact, a valid finite-domain exclusion, or a measured unresolved bound gap. Repeated speculative edits without improving one of those outputs are not evidence of progress.

## 8. A zero-gain neighborhood can be certified before search

Let pi_0 be a fixed parent policy and R_0 the union of states reachable under it from the specified initial supports, across the frozen laws. If a candidate chooses exactly the same action at every state in R_0, then its entire trajectory law and expected utility are identical to the parent's for every law. Proof is induction on time: the initial support is the same, an unchanged action gives the same transition distribution, and its successor support remains in R_0. A first visit outside the parent's reachable support would contradict that induction.

For affine scores, let a=pi_0(s), margin m_s,b=z_parent(s,a)-z_parent(s,b), and coefficient difference d_s,b=f(s,a)-f(s,b). On a radius-rho coordinate box, each changed margin is at least m_s,b-rho*||d_s,b||_1. If this lower bound is strictly positive for all reachable rival comparisons, every candidate in that box has identical control return. Comparisons with identically zero coefficient difference keep their fixed tie or fixed margin; the original first-index rule must be applied exactly.

This is a sufficient zero-gain certificate, not a claim that every profitable edit must have large norm. Baseline ties or small active margins may make the certified radius zero. Changed CE or Brier within a policy-stable region is a calibration change and can matter for a separately declared objective, but it cannot increase the fixed-policy expected return in this theorem.

The lemma gives a principled localization rule: inspect action boundaries at reachable states before spending forward/solver budget on arbitrary parameters. Occupancy or advantage can rank which boundary to branch on, but that heuristic cannot replace the admissible bound or justify pruning. If weights affect transition laws, sizing, rewards or reachability through a non-policy mechanism, the lemma's fixed-dynamics premise fails.
