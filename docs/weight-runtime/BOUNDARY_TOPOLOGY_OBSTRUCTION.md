# A structural obstruction to global contraction in the held-boundary graph

This is an independent mathematical review of a proposed WSP planning
exclusion. The conclusion is valid under the stated continuous torus model.
It is not a claim of a checkpoint defect, an accuracy improvement, or a
machine-level qualification of a floating-point implementation.

## Exact claim

Let `H >= 1`, `L > 0`, and `T = R^H / L Z^H`. Fix the external input. Suppose
that the boundary has a continuous, globally real-valued, periodic lift

\[
 \beta:\mathbb R^H\to\mathbb R^H,\qquad
 \beta(r+Ln)=\beta(r)\quad(n\in\mathbb Z^H),
\]

and that the state flow has a continuous identity-degree lift

\[
 \Phi:\mathbb R^H\to\mathbb R^H,\qquad
 \Phi(s+Lm)=\Phi(s)+Lm\quad(m\in\mathbb Z^H).
\]

A finite-time flow of a well-defined periodic C1 vector field has this form;
the following proof actually needs only these two continuity and lift
identities. Define the state update on `T x T` by

\[
 F(z,r)=\bigl(\beta(r)+\Phi(z-\beta(r)),\;\Phi(z-\beta(r))\bigr)\pmod L.
\]

There is **no** metric inducing the ordinary torus topology and no constant
`0 <= q < 1` such that

\[
 d(F(a),F(b))\le q\,d(a,b)\qquad\text{for every }a,b\in T\times T.
\]

No positive iterate of this map can satisfy such a global contraction either.
Changing finite weights inside a real periodic boundary expression, while
preserving this update graph and the lift identities, cannot remove the
obstruction.

## Proof by the integer winding action

Write the displayed expression before taking residues as `F_tilde`. For all
integer vectors `m,n`, periodicity gives

\[
 \widetilde F(z+Lm,r+Ln)
 =\widetilde F(z,r)+L(m,m).
\]

Consequently a unit loop in the `j`th `z` coordinate is mapped to one winding
in both output `z_j` and output `r_j`. A unit loop in any input `r` coordinate
has zero net winding in every output coordinate. In the coordinate-loop
bases, the induced first-homology map is therefore the integer matrix

\[
 A=F_*=
 \begin{pmatrix}I_H&0\\I_H&0\end{pmatrix}.
\]

In particular, `A != 0`, `A^2 = A`, and `(F^n)_* = A` for every integer
`n >= 1`. This calculation is independent of boundary magnitudes, derivatives,
learned weights, and any pointwise Jacobian estimate.

Suppose a global contraction with factor `q < 1` existed. A compatible metric
on the compact torus has finite diameter `D`. Thus

\[
 \operatorname{diam}F^n(T\times T)\le q^nD\longrightarrow0.
\]

Choose a finite cover of the torus by contractible coordinate neighborhoods.
Its Lebesgue number is positive. For sufficiently large `n`, the whole image
`F^n(T x T)` has diameter smaller than this number and lies in one of those
neighborhoods. The map `F^n` then factors through a contractible space, so its
induced map on first homology is zero. This contradicts `(F^n)_* = A != 0`.
The identical argument applied to any positive iterate proves the second
claim.

Using a finite contractible cover avoids an unnecessary assumption that small
balls in an arbitrary compatible metric must themselves be contractible. For
the usual flat torus metric, a ball below the injectivity radius is a simpler
equivalent argument.

The standard algebraic facts used here are the coordinate-loop description of
the torus fundamental group, its identification with first homology after
abelianization, functoriality of induced homology maps, and homotopy
invariance. See Allen Hatcher, [Algebraic Topology, Chapter 1, Example 1.13
and the product discussion](https://pi.math.cornell.edu/~hatcher/AT/ATch1.pdf),
and [Chapter 2, Theorem 2.10 and Section 2.A](https://pi.math.cornell.edu/~hatcher/AT/ATch2.pdf).
The matrix calculation and contraction contradiction above are derived for
this graph here, rather than quoted from those references.

## A stronger bound for the ordinary flat product metric

With equal coordinate periods and the usual Euclidean product metric, a
coordinate input loop has length `L`. Its image under any `F^n`, `n >= 1`,
has winding vector `(e_j,e_j)`. Every rectifiable loop with that winding has
length at least `sqrt(2) L`: a lift of the loop joins points separated by
`L(e_j,e_j)`, and curve length is at least endpoint distance.

If `F^n` is globally Lipschitz with constant `K_n`, its image-loop length is at
most `K_n L`. Hence `K_n >= sqrt(2)`. This quantitative bound is specific to
that equal-weight flat metric. The metric-independent conclusion is the
absence of any strict global contraction in a compatible metric.

For a differentiable scalar-flow graph the local derivative is also
consistent with this calculation. With `J = D Phi(z-beta(r))` and
`G = D beta(r)`, it is

\[
 DF=\begin{pmatrix}J&(I-J)G\\J&-JG\end{pmatrix}.
\]

This formula does not by itself imply that every local Jacobian is expanding.
The topological argument constrains the global map, not each sampled state.

## Explicit boundary cases

**Local attraction remains possible.** Set `beta=0`, take one circular
coordinate, and let `Phi` be a positive-time map of
`ds/dt = -sin(2 pi s/L)`. The origin is locally attracting; the opposite
equilibrium prevents a global contraction. A trained fixed initialization can
stay inside an attracting region without conflicting with this theorem.

**Even pointwise attraction of every initial state is not ruled out.** Set
`beta=0` and instead use the smooth periodic scalar flow

\[
 \dot s=-\bigl(1-\cos(2\pi s/L)\bigr).
\]

There is one equilibrium on the circle. Every representative initially in
`(0,L)` decreases toward zero as time increases; the equilibrium stays fixed.
The lifted solution exists for all finite times, and each finite-time circle
map is degree one. In the held-boundary map, one step places the state on the
diagonal and subsequent steps follow this scalar flow, so every initial state
converges pointwise to the diagonal equilibrium. Nevertheless, points
arbitrarily close to zero from the other side eventually make a large
excursion before returning. The equilibrium is not Lyapunov stable, the
convergence is not uniform over all initial states, and all finite-time image
sets retain their winding. Thus “every orbit eventually approaches one
point” must not be silently substituted for the contraction property.

**Restricted domains and observed trajectories are different claims.** A
contractible invariant subset, a finite set of reachable states, a fixed
initialization, a local neighborhood, a distributional statement, and a
random stability criterion are not the entire state torus. This proof does
not decide them. A seminorm that ignores some state coordinates is also not
a metric on the full torus.

**A change of state graph needs a new proof.** An independent boundary state,
an explicit reset map, a discontinuous first-passage jump, a nonperiodic
message, or a different flow degree does not automatically have the matrix
`A` above. Removing this obstruction would not by itself prove stability or
task quality for the new graph.

**Finite precision is a separate implementation claim.** A finite floating-
point state set is not the continuous torus. Rounding, lookup interpolation,
branch cuts, table seams and nonfinite values cannot be qualified merely by
citing this proof. In particular this is not a bitwise-machine hard rejection
unless the requested goal explicitly concerns the stated continuous model,
or an independent semantic bridge establishes the required hypotheses.

## Binding to the reviewed BoundaryEncoder source

The reviewed `boundary_encoder.py` bytes have SHA256
`58047ff994ac3e9f460694d875e8ea766c9a509c53932e93bc2d763ec670ceae`.
The source fixes `L = 17/20`, holds an explicit state, forms
`boundary = 0.2 * tanh(input(token) + recurrent(message))`, computes
`before = state - boundary`, applies `flow(before, ..., 0.1, backend)`, sets
`state = remainder(boundary + after, L)`, and feeds `message(after)` into the
next step. Its zero-flow arm keeps state fixed and sets `after=before`, which
is the same ideal graph with `Phi` equal to the identity.

Under a periodic continuous interpretation of the message and an identity-
degree continuous flow, the lifted state `(z,r)` can therefore represent this
recurrence. The ideal sine/cosine message has the required periodicity.
The imported `FinancialPriceMessage` and numerical native flow are separate
dependencies; this source review alone does not certify their continuity,
periodic seams, interpolation, module-resolution provenance or floating-point
semantics. The seven-price scorer and TRAIN32 scalar bound are separate
models and have not been substituted for this BoundaryEncoder.

The actual encoder starts from a fixed registered state and finite sequence
lengths, and its readout aggregates messages. Those task settings do not
request all initial states on the torus. This structural exclusion therefore
cannot be used to infer poor classification, poor financial return, or a
necessary quality gain from reset.

## Safe planning use

A planner may record this as a conditional structural infeasibility witness
for the precise goal “make this continuous full-torus graph a strict global
contraction using only weights that preserve the two lift identities.” It
must bind the graph, the domain and metric meaning, and the allowed edit
family. Without those hypothesis checks it remains a mathematical advisory
result. It conveys no artifact publication authority, no model-admission
permission, no NDU optimum and no guarantee on unseen data.
