# Quotient-aware planning for the fixed shared cosine head

Status: derived mathematics and a bounded native numerical core. No new real
checkpoint candidate, parameter edit, held evaluation or quality result is
reported by this directory at creation.

## 1. The specific structural waste being tested

The authenticated profile uses the same W in K W and T W, followed by both
row normalizers and a gain of 12. In the unclamped domain, its scores depend
only on G = W W^T. A generic direction in the 24,576 factor coordinates can
therefore spend Frobenius radius on a change with zero first-order score effect.
The existing compiler decomposes its target gradient into sixteen rank-one
SVD directions. The full gradient is orthogonal to known gauges, but an
individual rank-one component need not be. Reweighting those components can
reintroduce a useless component.

This is a testable structural hypothesis. The actual parent rank, amount of
wasted norm and any quality benefit have not yet been measured. Removing a
null direction of this cached-head function is not permission to alter an
unexamined consumer of W elsewhere in a network.

## 2. Minimum-norm lift in the rectangular factor space

Let W be d-by-m, m >= d, with G = W W^T positive definite. Equip all matrix
spaces with their ordinary Frobenius inner products. Define

    L(D) = D W^T + W D^T.

For a symmetric matrix S, cyclicity of trace gives

    <S,L(D)> = <2 S W,D>,

so the adjoint range is {A W : A symmetric}. To preserve L(D), solve

    A G + G A = L(D).

Diagonalizing G = U diag(lambda) U^T gives the unique symmetric solution

    (U^T A U)[i,j] = (U^T L(D) U)[i,j] / (lambda[i] + lambda[j]).

Define P_h(D) = A W. It lies in range(L*) and L(D - P_h(D)) = 0.
The fundamental orthogonal decomposition into ker(L) and range(L*) therefore
proves that P_h is the Frobenius orthogonal projector, including for this
rectangular factor. Consequently:

- L(P_h(D)) = L(D);
- P_h is self-adjoint and idempotent;
- ||P_h(D)||^2 <= ||D||^2;
- ||D||^2 = ||P_h(D)||^2 + ||D - P_h(D)||^2.

Every differentiable function of G has identical directional derivatives on
D and P_h(D). This statement is stronger than a single training-set numerical
test, but depends on the complete function actually being a function of G.

The horizontal geometry and Sylvester equation are established results;
see Bhatia, Jain and Lim, [arXiv:1712.01504](https://arxiv.org/abs/1712.01504),
sections 2 and 4. The adjoint argument above supplies the rectangular
form needed by the present profile, rather than assuming an invertible
96-by-256 matrix.

## 3. The additional common-scale null direction

For the smooth normalized cosine function, scaling G by a positive scalar
does not change scores. W itself lies in range(L*), since W = I W. Define

    c(D) = <P_h(D),W> / ||W||^2,
    P_q(D) = P_h(D) - c(D) W.

P_q is the orthogonal projector onto range(L*) intersected with W-perpendicular.
Its Gram differential is

    L(P_q(D)) = L(D) - 2 c(D) G.

The score derivative in the G direction is zero, hence

    J_score(P_q(D)) = J_score(D).

This scale statement is local to the unclamped domain. Every cached key and
class projection must have norm strictly above epsilon = 1e-12.
If a normalizer is on its floor, common scaling may change the score; if both
normalizers are clamped it can scale the score quadratically. The new core
does not evaluate these norms. A future source-bound caller must use the
existing native prepared-context admission and actual final candidate checks.
An unverified norm condition is an abstention, not a reason to replace the
normalizer.

A hand-computable example uses W = [[1,0,0],[0,2,0]] and
D = [[.2,.3,.4],[-.1,.5,.6]]. The horizontal lift is
[[.2,.2,0],[.1,.5,0]], and removal of common scale gives
[[-.04,.2,0],[.1,.02,0]]. Squared direction norm falls from .91 to .34 to
.052 while the ideal cosine's first-order response is unchanged. This is a
synthetic example, not an observation about a Hepta checkpoint.

## 4. A precise local surrogate comparison

Let D_1,...,D_k be the original Frobenius-orthonormal rank-one directions,
k <= 16. Apply either projector and write

    B[i,j] = <P D_i,P D_j>.

Because P is an orthogonal projector, 0 <= B <= I. Suppose g and F are the
original same-score-Jacobian target gradient and new-plus-retained
Gauss-Newton/Fisher matrix. Both are unchanged in the original coefficient
coordinates, because J P D_i = J D_i. The projected local problem is

    min_alpha  g^T alpha + .5 alpha^T F alpha + .001 alpha^T B alpha
    subject to alpha^T B alpha <= R^2.

The existing problem uses B = I. Every old feasible coefficient vector
remains feasible, and its projected regularizer cannot increase.
Therefore the exact optimum of the projected local problem is no greater
than the exact optimum of the old local problem.

This compares surrogate objective values only. The finite-step Gram matrix
has a second-order D D^T term that generally changes after projection.
There is no theorem here that the actual new/retained losses, argmax, task
value or new-world outcomes improve. Existing represented-radius and DEV
gates remain necessary. More available geometric freedom can also increase
overfitting.

For positive definite B, diagonalize and use alpha = B^{-1/2} z.
The problem becomes the already implemented small SPD quadratic on a
Euclidean ball, with Hessian B^{-1/2} F B^{-1/2} + .002 I.
The code uses an equivalent eigenbasis whitening, then checks stationarity
back in the original coefficient coordinates.

A singular B can theoretically be handled by a quotient with compatibility
conditions on g and F. This implementation deliberately refuses it. It
also refuses relative eigenvalues below 1e-10, failed bounded eigensolvers
and failed projection residuals. No pseudoinverse, dropped direction or
extra regularization is silently introduced. On such an abstention the
theoretical full-span comparison is not an achieved numerical result.

## 5. What a finite metric orbit can and cannot guarantee

For full-row-rank W0 with G0 = W0 W0^T, the least factor distance to a
specified positive definite G is the Bures distance:

    min_{W W^T = G} ||W - W0||_F^2
      = tr(G) + tr(G0) - 2 tr((G0^(1/2) G G0^(1/2))^(1/2)).

One attaining factor is W = A W0, where

    A = G0^(-1/2) (G0^(1/2) G G0^(1/2))^(1/2) G0^(-1/2).

The standard factor/Procrustes minimum is the same cited matrix-geometric
identity, applied to factors with enough columns. This is useful for a
future finite gauge compaction but is not implemented by the linear
projector above.

There is also a closed scalar minimization over the score-equivalent ray
alpha G, alpha > 0. Set C = tr((G0^(1/2) G G0^(1/2))^(1/2)).
Then the distance is alpha tr(G) + tr(G0) - 2 sqrt(alpha) C.
Its minimum occurs at sqrt(alpha) = C / tr(G), with value
tr(G0) - C^2/tr(G). This follows by completing the square in sqrt(alpha).
The selected representative must still remain in the unclamped domain.

These are real-arithmetic identities. Rounding a nearest factor to stored F32
need not preserve Gram matrices, scores or argmax bit-for-bit. A proposed
finite compaction would require its own represented-radius and function
checks, and a separate source-frozen experiment; it cannot be slipped into
the current fixed Renewal confirmation or current native compiler.

## 6. Controls and planned interpretation

The isolated core has eight focused controls: a hand-solved Lyapunov case;
removal of rotation/scale directions; projector identities; an actual
two-sided synthetic JVP comparison; rank/conditioning refusals; a scalar
closed-form generalized ball; local-surrogate comparison with an independent
angular scan; and invalid generalized geometry refusal.

Only the synthetic JVP control invokes a numerical model kernel:
two tiny synthetic score/gradient/JVP contexts. The pure projector and ball
solver invoke no score, gradient or model I/O. An actual future ablation
would need to count every original compiler call, source read, Gram
eigensolve, generalized-ball solve, repeated DEV context and failed attempt.

This directory does not change any current qualified head, fresh arm, budget,
model transaction or live Runtime deployment.
