# Preserving a small positive ridge penalty in native planning

The unconstrained native `weight_linear_ridge_plan` now has a bounded augmented
QR fallback. Its inputs and supervised objective are unchanged. It still returns
an isolated proposal and does not authenticate a checkpoint, activate a model,
or establish an improvement on unseen tasks.

The earlier implementation first formed `Xᵀ D X + lambda I`. For collinear or
nearly collinear features, a mathematically positive penalty can disappear when
added to a large F64 Gram diagonal. Cholesky can then fail; it can also succeed
on a rounded positive matrix that no longer contains the declared penalty. A
small residual against that already rounded matrix does not detect this loss.

For example, the one-row problem `X=[1,1]`, `y=2`, zero anchor and
`lambda=1e-16` has a unique real solution close to `[1,1]`. Its formed F64 Gram
matrix has all four entries equal to one and fails Cholesky. The analogous
`X=[1e8,1e8]`, `y=2e8`, `lambda=1` has the same issue.

The planner accumulates the Gram matrix before adding the penalty and records
whether every diagonal increases. If any addition loses the penalty, or the
Cholesky factor loses positive definiteness, the unconstrained path solves

\[
\min_\Delta\left\|
\begin{bmatrix}\sqrt D X\\\sqrt\lambda I\end{bmatrix}\Delta-
\begin{bmatrix}\sqrt D(y-X\theta_0)\\0\end{bmatrix}
\right\|_2^2,\qquad\theta=\theta_0+\Delta.
\]

Incremental Givens rotations update a square triangular factor. This retains
the declared square-root penalty without forming another normal matrix. It
uses `O(p²)` temporary scalar storage and no gradients, label-free learning,
automatic feature rescaling or added diagonal jitter. Targets remain explicit
training data. The ordinary well-resolved Cholesky and exact-anchor cases keep
their fast paths.

The fallback charges its additional arithmetic **before allocation or work**
against the existing 80,000,000-unit request ceiling and shares the original
30-second deadline. It checks finite arithmetic, a conservative triangular
diagonal rank screen, triangular and normal-equation residual diagnostics, the
fitted objective and finite F32 export. Problems whose augmented factor cannot
be resolved in F64 continue to fail explicitly. These numerical screens are not
outward error bounds or exact optimality proofs.

Each output reports its selected solver, visibility of the penalty in the
formed diagonal, additional work and the QR diagnostics when applicable. The
request reports the number of QR fallbacks and total admitted arithmetic units.
F32 element edits still contain the exact expected/replacement bytes, and all
checkpoint authentication and supplied-row evaluation remain with the existing
artifact and guard operations.

The optional **joint L2 trust region is unchanged**. It cannot silently use an
unconstrained QR answer: its own multiplier solve, represented-F32 budget and
refusal behavior remain in force. This change does not make the constrained
solver robust to every ill-conditioned problem, prove a global NDU optimum or
show that changing an actual model's weights improves its end-to-end task value.

Regression tests cover the collinear witnesses, a case where Cholesky succeeds
despite losing the penalty, preservation of the proximal anchor's nullspace
component, separate output weights, zero-weight rows, unresolved rank, budget
and deadline refusal, exact F32 edit bytes, and trust-region non-bypass.
