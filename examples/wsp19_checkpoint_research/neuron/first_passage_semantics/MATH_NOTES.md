# Endpoint, first passage, retained history, and diagnostic reset

These notes justify the finite-state constructions in `run_semantics.py`.
They do not prove the original learned law describes an unknown environment,
or that a particular Hepta neural representation has lost history.

## 1. Actual rate source and state labels

The input is the original trained fit53 A checkpoint identified in
`PROTOCOL_FROZEN.json`. The three 33-state matrices are read directly from
`core.generators`; no rates are estimated, invented, or reconstructed from
assumed physical parameters. Their off-diagonal binary64 words are preserved.
For the derived numerical model, each diagonal is recomputed as the negative
sum of its off-diagonal rates. The measured maximum change is retained in the
results, together with comparisons to the original stored generator and tables.

In the mathematical formulas, Q denotes the conservative generator defined
by those nonnegative off-diagonal rates. Floating-point exponentials and ODEs
are numerical checks of this model, not exact interval certificates.

The stored index order is not coordinate order: indices 0 through 30 are
internal ascending nodes, and indices 31 and 32 are lower/upper reference
nodes. Consequently the fixed coordinate thresholds at indices 8 and 24 give

\[
L=\{0,\ldots,8,31\},\qquad U=\{24,\ldots,30,32\},\qquad
I=\{9,\ldots,23\}.
\]

The initial index is the requested c=16. Its normalized coordinate is +0.0625,
the midpoint of these diagnostic thresholds, rather than coordinate zero.
The horizon uses the original table time units. It is not assigned a new
physical interpretation such as seconds.

## 2. Endpoint and single-target ever-hit probabilities

With row distributions, the endpoint law is

\[
p(t)=e_c^T e^{Qt},\quad E_U(t)=p(t)\mathbf 1_U,\quad E_L(t)=p(t)\mathbf 1_L.
\]

Define \(\tau_U=\inf\{t\ge0:X_t\in U\}\), and similarly for L. Because
the initial state lies in I, the upper ever-hit probability is

\[
H_U(t)=\Pr_c(\tau_U\le t)=1-e_c^T e^{Q_{JJ}t}\mathbf1,
\qquad J=U^c.
\]

The restricted Q matrix is a killed generator, not a row-normalized transition
matrix. It retains paths visiting L, including the original checkpoint's
reference-node recovery behavior, before they eventually reach U. The
independent backward equation used in the implementation is

\[
h_U'(t)=Q_{JJ}h_U(t)+Q_{JU}\mathbf1,\qquad h_U(0)=0.
\]

The analogous construction gives H_L. Endpoint and ever-hit probabilities
differ by an explicitly measurable returned-path mass:

\[
H_U(t)-E_U(t)=\Pr_c(\tau_U\le t,\ X_t\notin U)\ge0.
\]

This identity follows because being in U at t implies having visited U by t.
It does not require an assumption about whether the later return is caused
by diffusion, drift, or an existing renewal/reset transition.

## 3. First side and finite-horizon survival

Let T=Q_II, r_L=Q_IL 1, and r_U=Q_IU 1. Collapse each target set into its own
absorbing state, yielding the 17-state generator

\[
Q_{\rm first}=\begin{pmatrix}T&r_L&r_U\\0&0&0\\0&0&0\end{pmatrix}.
\]

Its absorbing masses are the probabilities F_L and F_U that the first target
visited by time t is lower or upper; its remaining interior mass is survival S.
Equivalently,

\[
F_a(t)=\int_0^t e_c^T e^{Tu}r_a\,du,\qquad
S(t)=e_c^T e^{Tt}\mathbf1,\qquad F_L(t)+F_U(t)+S(t)=1.
\]

The independent ODE check solves the three columns simultaneously:
\(f_a'=Tf_a+r_a,\ f_a(0)=0\), and \(s'=Ts,\ s(0)=\mathbf1\).
First-side probabilities are mutually exclusive, but they do not sum to one
at a finite horizon unless survival is zero.

## 4. History augmentation and overlapping ever-hit channels

Attach one of five history modes to the current physical state:

1. no target hit;
2. lower only, lower was first;
3. upper only, upper was first;
4. both hit, lower was first;
5. both hit, upper was first.

An original jump x→y at rate Q_xy keeps the mode or updates it according to
membership of y in L or U. This defines a 165-state generator. The update map
is deterministic, and summing over history modes gives back the original
physical generator. Thus its physical marginal must equal exp(Qt), while
its mode probabilities separately identify H_L, H_U, F_L, F_U, S, and the
overlap B=Pr(tau_L≤t,tau_U≤t).

Inclusion-exclusion gives

\[
H_L(t)+H_U(t)=\Pr(\tau_L\wedge\tau_U\le t)+B(t)=1-S(t)+B(t).
\]

The two ever-hit events need not be exclusive. A finite positive-rate path
can reach one threshold and later the other before t. The actual retained
15 cases all show positive overlap, not just a hypothetical graph. Even
when their sum is below one, that does not make the channels complementary:
survival and overlap contribute different terms. The equality H_L+H_U=1
could occur accidentally at a particular horizon without establishing
complementarity as an event definition.

The checkpoint task's original complementary endpoint sign labels and these
two threshold events are different queries. There is no assertion that a
previous p/(1-p) endpoint implementation violated its own declared task.

## 5. Added instantaneous-reset diagnostic

The second model deliberately changes the event graph. On entry into either
diagnostic target set, it immediately returns to c=16. This is not asserted
to be the checkpoint's physical reset implementation. In particular, the
base model's reference-node recovery rows are retained in the base analysis,
whereas this new diagnostic resets at internal thresholds before those
reference nodes are occupied.

All rates still come from Q: keep T's internal transition rates and redirect
the target-entry rates r_L and r_U to c. If history is forgotten, the
15-state physical generator is

\[
R=T+(r_L+r_U)e_c^T.
\]

If history is retained, use 15 physical states times the same five modes.
A target-entry event updates the history mode and redirects the physical
destination to c. An event that leaves the complete augmented state unchanged
is not counted as an off-diagonal state jump. The resulting 75-state generator
has physical marginal R; this is separately checked against exp(Rt).

Until the first target hit, the original and added-reset models coincide.
Their first-side distributions and survival are therefore identical. Their
later ever-hit overlap can differ because reset changes future visits.
An independent reset lower-ever equation is

\[
h_L'=(T+r_Ue_c^T)h_L+r_L,\qquad h_L(0)=0,
\]

where an upper event reinjects probability at c while a lower event counts
as absorption. Swap L and U for the other channel. These ODEs do not use the
five-mode generator construction and agree with its reported ever-hit masses.

Instantaneous reset gives zero endpoint occupancy in either target set at
the fixed observation time, while retained historical-hit probabilities can
be positive and their sum can exceed one. Resetting the physical state does
not logically reset a task that asks whether an event occurred earlier.

## 6. What the memory witness proves about a readout

Augmented states (c,none), (c,lower-only), (c,upper-only), and (c,both) have the
same physical coordinate but different historical-event labels. The recorded
joint masses at c show these histories have positive probability under the
actual source rates, both with and without the added reset.

Let projection A discard the history mode. The distributions
\(\mu_0=\delta_{(c,none)}\) and \(\mu_1=\delta_{(c,both)}\) have identical
physical marginals Aμ0=Aμ1=δc, but their past-event labels differ. Therefore no
function of the projected marginal alone can recover those labels uniformly
over the two histories. More generally, a deterministic readout of identical
features cannot return different required outputs. Increasing the precision
of the same affine-head fit cannot remove this information conflict.

This is a conditional representation statement, not a diagnosis of every
existing Hepta feature vector. A system that retains the event flag, an
appropriate joint posterior, or enough history may already distinguish the
states. Given only a fixed initial condition, elapsed time, and a known Q,
one can also recompute an unconditional hit probability with the killed-chain
formula. That is different from recovering a conditioned episode's missing
history from its current physical state. Before claiming an actual weight
defect, inspect the actual feature map and target semantics.

## 7. Numerical verification and proof boundary

Each of the five propagated generators is also evaluated by uniformization:
choose lambda=1.01 max(-Q_ii), form P=I+Q/lambda, and sum

\[
e_c^T e^{Qt}=\sum_{k=0}^{\infty}
 e^{-\lambda t}\frac{(\lambda t)^k}{k!}\,e_c^TP^k.
\]

The declared Poisson tail bound fixes a finite cutoff. This is a discrete
random-walk recursion, independent of the matrix-exponential implementation.
Conservation, nonnegativity, physical marginals, impossible history states,
first-side partitions, inclusion-exclusion, return identities, and the
separate backward ODEs are all checked against predeclared tolerances.

The exact identities above are mathematical properties of the declared finite
CTMC. The executed SciPy calculations are binary64 numerical evidence with
explicit truncation and integration controls. They are not a formal numerical
certificate for arbitrary rates, an exact continuous diffusion computation,
a test of the live model, or a repair/quality claim.
