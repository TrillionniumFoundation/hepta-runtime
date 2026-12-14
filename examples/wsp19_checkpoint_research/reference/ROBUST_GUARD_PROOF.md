# Conditional policy improvement under interval laws

This is a research reference implementation for finite acyclic decision graphs. It does not estimate transition uncertainty, establish market coverage, inspect a neural circuit, or authorize model deployment. `robust_policy_guard.py` uses exact rational coefficients to distinguish a proof under supplied assumptions from a floating-point experiment.

## Model and input contract

Number states in topological order. Every edge goes to a strictly larger index, and each action has either a terminal reward or a reward plus a probability distribution over later states. Each reward lies in a supplied interval; each edge probability lies in a supplied interval whose intersection with the probability simplex is nonempty. Outcome-specific fees are fixed nonnegative rational numbers and are subtracted inside the expectation. The model is fully observable with the supplied state; omitted history, pending actions, reset state, charges or risk state invalidate an application of the result to the original process.

Let M be any fixed model satisfying all these bounds and let pi be a fixed deterministic baseline policy. The model may have arbitrary coupling between its rows: independence of the uncertainty across rows is not needed for validity. Replacing a coupled uncertainty set by the Cartesian product of its interval rows enlarges it, usually making the resulting bound conservative.

For a terminal action, LQ and UQ are its reward bounds. Otherwise compute

\[
LQ^\pi(s,a)=r_-(s,a)+\min_{p\in P_{s,a}}\sum_t p_t\,[L^\pi(t)-c_{sat}],
\]

\[
UQ^\pi(s,a)=r_+(s,a)+\max_{p\in P_{s,a}}\sum_t p_t\,[U^\pi(t)-c_{sat}],
\]

where P is a box intersected with the simplex, and set the baseline state bounds to the bounds of its baseline action. Backward induction gives

\[
L^\pi(s)\le V_M^\pi(s)\le U^\pi(s),\qquad
LQ^\pi(s,a)\le Q_M^\pi(s,a)\le UQ^\pi(s,a)
\]

for every admissible M. The linear optimization in each row starts at all lower probability bounds and allocates remaining mass in increasing or decreasing order of the outcome value **after its fee**. An exchange argument proves optimality: moving mass from a worse coefficient to a better coefficient cannot worsen the respective objective. Exact Fraction arithmetic includes zero probabilities and arbitrarily small positive advantages without an arbitrary tolerance.

## Acceptance rule and proof

For a proposed action a, accept it only if

\[
LQ^\pi(s,a)-U^\pi(s)\ge m\ge0.
\]

Otherwise retain pi(s). The guard may accept several states simultaneously, yielding pi'. For any admissible M, the accepted actions have nonnegative baseline-policy advantage; retained actions have exactly zero advantage. Define D(s)=V_M^{pi'}(s)-V_M^pi(s). For a nonterminal selected action,

\[
D(s)=\left[Q_M^\pi(s,\pi'(s))-V_M^\pi(s)\right]
       +\sum_t P_M(t\mid s,\pi'(s))D(t).
\]

Terminal states satisfy D(s)>=0 directly. All children precede the parent in the backward induction, so every summand is nonnegative and D(s)>=0 at every state. This establishes simultaneous policy improvement without assuming that each change is evaluated against an already edited baseline.

The implementation computes intervals against the original baseline, then evaluates the selected policy's intervals only for reporting. Comparing a candidate's robust worst-case value with a baseline's robust worst-case value would be insufficient: the two worst cases could be different models. The lower-versus-upper test deliberately avoids that error.

The returned nondecrease flag certifies **only the returned filtered policy**, even if some or all proposed changes were rejected. It must never be interpreted as approval of the original proposed checkpoint. A positive local acceptance margin also need not give positive root improvement when the changed state is unreachable.

This is not an optimal joint planner. For example, let the old root action terminate with reward 1 and the new action transition to another state whose old reward is 0 and proposed reward is 2. The whole proposal improves the root to 2, but the baseline-continuation guard rejects the root change and accepts only the downstream change. The filtered root remains 1. Rejecting such synergy is compatible with the sufficient guarantee.

## What the certificate does not establish

The statement is conditional on the actual process belonging to the supplied uncertainty set. A band chosen around a learned transition table has no empirical or statistical coverage guarantee by construction. If a different law lies outside even one relevant interval, this certificate makes no assertion about that law. Likewise, an envelope formed using evaluation truth is a proof-control diagnostic and not an implementable learned uncertainty estimator.

The code solves a policy selection problem; it does not prove that a neural weight vector realizes the selected action at every state. A subsequent weight compiler must verify those action constraints after serialization, quantization and the actual forward implementation. It must also reject incomplete state enumeration, a changed baseline identity, a changed utility type, or an evaluator that omits fees or resets. Such identity and coverage checks are external to this mathematical reference.

For an infinite-horizon cyclic MDP an additional contraction or transience argument is required; the present code rejects cycles. Risk-sensitive or history-dependent NDU objectives require an appropriate augmented state and Bellman model. Profit in a real trading process is not certified by this finite-model argument.

## Executed verification

Eleven unit tests check an optimistic wrong-law candidate, accepted proposals across 31 probability instances, simultaneous downstream improvement, an advantage smaller than one binary64 ulp, independent enumeration of box-simplex vertices, invalid graph/numeric inputs, a positive margin, outcome-specific fees that reverse the coefficient ordering, rejected joint synergy, conservative rejection of a coupled benefit, and a positive local margin with zero root gain. The last three were added after independent review identified specific overinterpretation risks. These are implementation checks supporting the proof; they are not empirical market validation.

The separate fit53 follow-up protocol uses two already exposed schedules, so its results must be described as a mechanism diagnostic and cannot be called an untouched test. Its learned-only interval band and oracle envelope are both fixed before that follow-up executes.
