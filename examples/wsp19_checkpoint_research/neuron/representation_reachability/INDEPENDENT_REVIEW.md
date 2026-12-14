# Independent review of the frozen Q-only reachability diagnostic

Reviewed `run_diagnostic.py`, its `RESULTS.json` and `WITNESSES.json`, the original
`NumpyPolicy.predict`, and `fresh_law_audit.run_audit.law_graph`. No new holdout
schedule was generated or scored by this review.

## Mathematical conclusion

The upper-bound argument is sound for finite Q-only edits with the baseline
representation, physical parameters and Belief output fixed. The actual actor
scores are `[0, Q_wait, Q_read, Q_repair, 1-2p, 2p-1]`. Its terminal choice,
conditional on choosing any terminal action, must therefore be the legal
terminal score winner, including the original first-index tie rule. Arbitrary
Q edits cannot select a different terminal action. Allowing each state to choose
any legal continuation action independently removes all shared-weight and
feature constraints, so it relaxes the real Q147 policy class. Dynamic
programming over this relaxed action set consequently gives an upper bound
for every valid Q147 edit on the stated finite law.

`law_graph` checks that every edge increases `tick` by exactly one and has a
nonnegative fee and probability. The reverse tick order in this diagnostic is
therefore a valid finite-DAG evaluation order. Terminal rewards, continuation
fees and legal masks are handled consistently. Current sunk charges are omitted
from both compared continuation values, so they do not alter their gap.

## Exactness and scope

The fractions are exact for the expressly rationalized finite law: every
binary64 edge probability is converted to a Fraction and normalized by its
exact row sum; fees and terminal rewards retain their binary64 values exactly.
They are not an exact arithmetic evaluation of unnormalized floating rows or
the underlying continuous analytical model. The recorded normalization and
floating-value agreement checks make that boundary reviewable.

The observed 241 IID and 350 OOD independent-law states with a ceiling gap, and
the 146/315 strict terminal obstructions, match the saved aggregate. The OOD
mean **root** gap is 0.030666380327614824; 0.6283666514485287 is the worst gap
over **all states**, not the worst root gap. Witnesses give the fixed terminal
score winner, optimal action and exact rational gap, permitting direct review.

The 906 duplicate hidden-vector groups have no empty intersection of their
1e-8-near-optimal action sets. This reports absence of that particular exact
collision obstruction in these exposed states. It does not prove that the
representation is sufficient, that the action constraints are linearly
separable, or that any shared Q147 weights attain the relaxed upper bound.

## Consequence

The results justify prioritizing the fixed terminal/Belief circuit for some of
the observed residual loss. They do not uniquely identify damaged Belief
weights: a Belief target, calibration, represented information, or the fixed
Call/Put score mapping could produce the same obstruction. These are reused
synthetic development worlds, so this diagnostic makes no new-data or live
market performance claim.

Review method: independent source and saved-evidence review; no repetition of
the root diagnostic run, no additional checkpoint modification.
