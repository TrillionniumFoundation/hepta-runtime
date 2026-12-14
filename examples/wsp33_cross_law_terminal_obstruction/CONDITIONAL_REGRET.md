# Conditional two-submit minimax regret: a cross-law conflict

This note is a mathematical addition. It does not change the four frozen WSP33
source/protocol files, start its scan, select another state, or alter WSP29/30
expectations. Any numerical instantiation must use the first witness selected
by that frozen scan, with its original stored-word Fractions.

## Setting and exact bound

Fix one observable task/state/mask. Both submit actions are legal. Let the
expected reward gap of submit1 minus submit0 be \(a>0\) in one known point law
and \(-b<0\) in the other, where \(b>0\). A shared law-blind randomized
two-submit policy selects submit1 with probability \(q\in[0,1]\). Regret is
relative to the better of these two submits under the actual law, at this state.

The two conditional regrets are

\[
R_+(q)=a(1-q),\qquad R_-(q)=bq.
\]

For every \(q\), their maximum is at least the convex combination with
coefficients \(b/(a+b)\) and \(a/(a+b)\):

\[
\max\{R_+(q),R_-(q)\}
\ge \frac{b}{a+b}a(1-q)+\frac{a}{a+b}bq
=\frac{ab}{a+b}.
\]

Equality is attained by \(q^*=a/(a+b)\), which makes both regrets equal. Hence

\[
\min_{0\le q\le1}\max\{R_+(q),R_-(q)\}
=\frac{ab}{a+b}>0.
\]

Equivalently, for two stored gaps \(d_1>0>d_2\),

\[
q^*=\frac{d_1}{d_1-d_2},\qquad
R^*=\frac{d_1(-d_2)}{d_1-d_2}.
\]

Among deterministic two-submit choices, the corresponding optimum is
\(\min(a,b)\). Randomization can reduce worst-case conditional regret, but cannot
make it zero when both gaps are strict. These are elementary exact identities;
no solver, gradients or hidden features are required.

## Interpretation and exclusions

The same state has one input and two incompatible oracle labels because the
law is unobserved by this terminal-direction function. Any common weight edit
still produces one choice distribution at that input. Increasing hidden width
or training longer does not by itself add the missing law information.

This statement does not diagnose a same-law representation alias. It is also
not a full-policy regret lower bound: continuation can reveal information or
change the later state, and STOP can be a different decision. It does not rule
out a feasible shared NDU objective, robust compromise, both-law improvement over
a weak baseline, or single-law Belief repair. It covers only these two known
point laws and the two legal submits at this fixed state; it says nothing about
unknown laws. It also does not assign a global state-visitation weight.

Saved binary64 reward words are converted individually to exact rational values.
The resulting regret is exact for those saved expectations, not asserted to be
the exact unrounded CTMC value. A later first-witness arithmetic receipt is
descriptive, not a new validation set, new edit, or second population scan.
