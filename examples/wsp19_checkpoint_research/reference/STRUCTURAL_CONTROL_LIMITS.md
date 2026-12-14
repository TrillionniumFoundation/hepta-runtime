# From weight defects to an explicit control contract

This note separates proven restrictions of the actual exported `fit53` actor from proposed extensions. It does not alter its checkpoint, task, protocol or the frozen Kaggle candidates. It does not claim a corresponding defect in the private resident Laya model.

## 1. A positive-margin STOP is absent from this actor's parameter family

The original actor computes

\[
q(s)=[0,Q_w(s),Q_r(s),Q_x(s),1-2p(s),2p(s)-1],
\qquad p(s)=\sigma(\ell(s)).
\]

In `joint_task.legal`, STOP, submit0 and submit1 are legal in every nonterminal state. The source is pinned to the historical export at [5669aa349fde9eb0b6692dbfaa55a1b9897f6e69](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint): `joint_deploy.py:NumpyPolicy.predict`, and `joint_task.py:legal`, `successor`, `evaluate_terminal`.

For every finite real logit, the two submission scores sum to zero. Hence

\[
\max(1-2p,2p-1)=|2p-1|\ge0=q_{STOP}.
\]

No choice of hidden, Belief or Q weights can give STOP a strictly positive margin over both legal submissions in this forward mapping. When `p=.5`, the three terminal scores tie. STOP can then win by the declared smallest-index argmax rule if all legal continuation scores are at most zero. Setting the Belief row and bias to zero and continuation rows to zero with negative continuation biases is one way to obtain an all-STOP policy, but this policy still has zero terminal margin. It does not invalidate the impossibility of **strict** STOP dominance.

The assertion is about finite valid forwards. It does not use NaN, overflow, illegal action masks, altered tie rules or changed output code as hidden extra degrees of freedom. Ordinary floating-point saturation to `p=.5` may widen a numerical tie region; it does not create a positive terminal STOP margin under these paired expressions.

### This is not, by itself, a defect of the original synthetic task

Its terminal reward is 0 for STOP and +1/-1 for correct/incorrect submission. Submitting or stopping adds no new charge; charges already accrued are common to the three alternatives. With the correct posterior, the scores above represent the correct expected terminal reward ordering. Calling the lack of an abstention band an observed task bug would therefore be wrong.

It is a restriction when asking this particular exported architecture to implement a different control problem. It cannot silently be treated as an arbitrary financial Call/Put/abstain model.

## 2. A cost or risk extension needs a different semantic contract

As a declared illustrative extension, suppose either submission incurs the same new cost `0 < kappa < 1`, measured in the same units as terminal reward. Then the appropriate net scores would be

\[
q_0=1-2p-\kappa,\quad q_1=2p-1-\kappa,\quad q_{STOP}=0.
\]

STOP strictly wins among terminal actions whenever

\[
|2p-1|<\kappa,
\qquad (1-\kappa)/2<p<(1+\kappa)/2.
\]

This is a terminal-action comparison. For STOP to strictly beat every legal action, each legal continuation Q must also be strictly negative; waiting or reading may otherwise have positive information value. A uniform margin `delta > 0` requires `|2p-1| <= kappa-delta` and every legal continuation Q to be at most `-delta`. A fee shared by STOP as well would cancel and would not produce this band.

This is an open interval. The old complementary mapping can realize only a tie at `p=.5`, regardless of how accurately its weights are edited. A shared terminal cost cannot be installed by modifying the old Belief scalar: the old two scores still sum to zero. It needs explicit terminal-payoff computation, suitable output degrees of freedom, or a different actor schema and evaluator. This example is a derivation, not a claim that this cost was present in the audited task or in the live trader.

Risk penalties, position inventory, execution latency and constraints can depend on history or state. If they do, their sufficient state must be retained. A penalty defined in currency cannot be added to a dimensionless Brier score without a declared conversion and objective. New costs must not be counted again if they are already in the transition reward.

## 3. Two path-event channels need not be complementary

Let L and U be the events that a trajectory ever reaches the lower and upper
thresholds before the horizon. Their probabilities satisfy

\[
P(L)+P(U)=P(L\cup U)+P(L\cap U),
\]

not a general sum-to-one identity. In the actual-generator immediate-reset
diagnostic, their sum exceeds one at the longer frozen horizon. A two-class
softmax or a single scalar mapped to `p, 1-p` cannot represent both of those
event probabilities in such a case, for any weights. Four joint masses for
neither/lower-only/upper-only/both can represent the two ever-hit marginals;
predicting first-side, order or crossing counts may require additional state.

This is a conditional representation restriction for the specified path
events. The original fit53 task instead predicts a binary deadline label and
does not claim that its two terminal channels are those two ever-hit
probabilities. The diagnostic therefore does not establish a bug in that
original task. A proposed First-Passage/Reset extension must bind its event
definitions before deciding whether two channels are complementary.

## 4. Three questions before paying for another optimization run

| Question | Executed evidence here | Consequence |
|---|---|---|
| Does the state distinguish the required event? | Actual CTMC endpoint, ever-hit, first-side and immediate-reset diagnostic; exact raw/hidden alias inspection on 7,773 old states | If the needed history is discarded, editing a function of the same projected state cannot recover it. No incompatible exact hidden aliases were observed in the present schedule set. |
| Can the permitted parameters realize the desired action? | Exact known-law Q-only ceiling; real resident last-row necessary-radius test; STOP structure above | An unreachable action requires changed support, budget or architecture, not more steps in the same restricted optimization problem. |
| Does the fitted action improve the declared full objective? | Direct ridge and converged GD match locally while both lose end-to-end utility; interval guard and actual weight compilation | Local residual, correct analytic transition arithmetic and full policy value are distinct acceptance conditions. |

These tests are conditional. Passing them does not establish generalization, a globally optimal program or future trading profit. Failing a necessary condition can, however, rule out an entire family of otherwise expensive retries.

## 5. What a Hepta Neuron / NDU edit request must bind

The concrete edit chain already exercised here is: fixed model and data identity, declared parameter support, analytic target/constraint construction, host solve, actual serialized forward, full finite-law value gate, native HIA parameter write, and exact inverse restoration. A general Agent should attach the following semantics to that chain:

1. **State and event:** physical coordinate, elapsed time, pending observations, uncertainty, reset/history flags and their interpretation. Endpoint membership, ever-hit and first-side are different labels.
2. **Law:** the generator/transition and observation assumptions. Verify coordinate ordering, boundary classification, row normalization and reset destinations before evaluating a head. Agreement of an implementation with its own stored transition table is not validation of the true environment.
3. **Terminal payoff:** which event each channel measures and the net utility of each legal action. Real financial Call/Put payoffs need not be complements. The current synthetic submit0/submit1 scores are not such a general option-payoff model.
4. **Continuation value:** future utility net of the declared branch-dependent fees, with future information and policy choices represented. A one-step target cannot be advertised as the final NDU objective without its continuation assumptions.
5. **Global objective and constraints:** the initial distribution, time horizon, reward units, resource cost, retention requirements and risk state. A mean root gain does not imply all-state nonregression; conversely an unreachable state can improve without affecting the chosen initial distribution.
6. **Numerical and lifecycle identity:** dtype, operation order, tie rule, rounding margin, expected old bits, full checkpoint hash, candidate lineage, actual forward qualification and recovery semantics.

For the present finite DAG, exact Bellman evaluation can certify stated known-law values without gradient training. The interval guard proves a sufficient policy improvement condition when the true fixed model belongs to its uncertainty set. It does not supply unknown-law statistical coverage or global optimality. The current HIA kernels implement the declared numerical solve, parameter transport and bounded single-row interval Bellman enclosure/gate; feature interpretation, objective construction, complete neural forward, whole-DAG baseline evidence and actual-law coverage remain host responsibilities.

An autonomous planner should therefore emit a testable diagnosis, a bounded parameter program and a predeclared acceptance argument. A rejected program is a useful result when it exposes a support, semantics or objective mismatch. Changing the objective or state schema is a new experiment and must not be disguised as a successful edit of the old model.

## Independent review

A separate read-only review checked the original task legal mask, successor charges, terminal evaluator, Oracle and actor formulas. It confirmed the proof and required the terminal-only and continuation qualifications above. No new model evaluation or candidate selection was performed for this note.
