# WSP33 — same-input cross-law terminal-direction obstruction

This is a new read-only diagnostic of the already exposed WSP30 snapshot. It
does not rerun WSP29 or reinterpret its failed feature-identity qualification.
The scientific script and machine-readable protocol must be sealed before the
single scan. Preserve the attempt and any failure; do not tune selection after
seeing labels.

## Fixed observation and budget

Bind the complete 440,923-byte WSP30 ZIP with SHA256
`3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f`.
Also bind both compressed private graphs, both NPZ observations, the private
snapshot manifest and the public completion result individually. The two worlds
remain in their original order, with 459 and 545 states: all 1,004 states are
scanned exactly once. Public task/state dictionaries and action masks are the
same for the two law labels at each state. A single CPU and 60 seconds are the
maximum budget. There are zero model loads, forwards, hidden-feature array
materializations, solver calls, native calls or parameter writes.

The NPZ reader materializes only `masks`, `learned__terminal_rewards` and
`independent__terminal_rewards`, six arrays across the two worlds. Reading and
hashing compressed ZIP/NPZ bytes is distinct from materializing their H arrays.
For every legal terminal action 0, 4 and 5, compare the exact rational value of
the saved binary64 reward with the normalized point graph; require no outgoing
edges and equal reward bounds. The labels use separately converted saved words:

\[
y_{s,\ell}=\operatorname{sign}\bigl(\operatorname{Fraction}(r_{s,\ell,5})
 -\operatorname{Fraction}(r_{s,\ell,4})\bigr).
\]

Do not round a floating subtraction before conversion. Both submit actions 4
and 5 must be legal under the shared mask. Count all nine label pairs in
`{-1,0,+1}²`; zero is a tie, not a strict class. Count excluded states and
opposite-label states with/without a legal continuation action. Select only the
first opposite strict pair, in original world/state order. Selection is not by
gap, convenience, model response or downstream outcome.

## Certificate and limits

WSP29 `build_dataset` creates one common feature vector for each state and uses
it under both law labels; the law is not an input feature. If a selected state
has `(+1,-1)` or `(-1,+1)`, its two signed rows are `h` and `-h`. For every common
finite feature vector and every beta, the dual coefficients `(1/2,1/2)` sum to
one and annihilate the signed rows exactly. The two inequalities require

\[
h^\top\beta\ge t,\qquad -h^\top\beta\ge t,
\quad\Longrightarrow\quad t\le0.
\]

The normalized WSP29 joint problem has feasible `beta=0,t=0`, so the optimum is
exactly zero if this conflict exists. A strict separator is impossible even
without a beta box. This proof does not require loading H or estimating its
cross-platform floating error. If no conflict is observed, report only absence
of this witness; do not infer separability.

This is a cross-law target conflict at the same observable input. It does not
diagnose a same-law hidden-feature alias, prove single-law Belief unrepairable,
or rule out a shared NDU compromise, a robust objective or information gathering
before submission. It labels only relative expected reward of the two submits,
not the best full-policy action in the presence of continuation or STOP. The
stored binary64 expectations are exact inputs to this certificate; they are not
claimed to equal an unrounded CTMC exponential. No new holdout, weight-edit
quality gain, unknown-law coverage, production adoption or successful WSP29
execution is claimed.

## Evidence and privacy

Public evidence contains input/source hashes, exhaustive aggregate counts,
non-sensitive world/state indices, labels, selected-context hash and the
symbolic certificate. Only the private first witness contains the actual
task/state/mask and exact/hex reward words. Do not publish complete private
graphs, arrays or the witness. Public and private output directories are
create-only and separate; no checkpoint or prior evidence is replaced.
