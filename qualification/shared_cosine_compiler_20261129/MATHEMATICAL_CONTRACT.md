# Objective compiler contract and limits

This is a mathematical contract for the fixed shared-factor research profile.
It does not supply empirical evidence for a different checkpoint or a financial
utility target.

## Both tied consumers

Let M = W W^T, a_i = x_i^T M x_i, b_c = t_c^T M t_c, and
s_ic = 12 x_i^T M t_c / sqrt(a_i b_c). Every a_i and b_c must exceed the
normalization epsilon squared. For a factor direction D,

    dM = D W^T + W D^T
    ds_ic = 12 x_i^T dM t_c / sqrt(a_i b_c)
            - s_ic (x_i^T dM x_i / a_i + t_c^T dM t_c / b_c) / 2.

Both denominator derivatives are required. The context's VJP is the adjoint of
this differential on symmetric M; its factor gradient is 2 sym(G_M) W.
Freezing projected text would remove real terms from the gradient.

At the parent, the objective is target cross entropy plus retained KL from the
parent distribution plus 0.001 ||W-W0||_F^2. The retained KL and parameter penalty
have zero gradient at W0. Consequently one target CE gradient is the complete
first derivative there; this statement would be false away from W0.

## Restricted directions and curvature

Let the gradient SVD be U diag(sigma) V^T. The retained directions are
Q_r = u_r v_r^T for r in the first sixteen singular pairs. They are orthonormal:

    <Q_r,Q_s>_F = (u_r^T u_s)(v_r^T v_s) = delta_rs.

Thus a represented subspace update D(alpha) = sum alpha_r Q_r has squared
Frobenius norm ||alpha||^2 before F32 rounding. This is a sixteen-dimensional
restricted direction space, not all matrices of rank at most sixteen.
Repeated singular values can permit different valid SVD bases; parity must
compare the resulting direction projectors, update and function, rather than
individual vector signs. There is no claim that truncation is invariant to
every degenerate rotation at a retained/discarded boundary.

For each row, let J be the exact score Jacobian along these directions.
Subtracting a class-constant row from J does not change J^T(p-y), because
sum(p-y)=0. It also does not change the probability covariance:

    F = mean J^T [diag(p)-p p^T] J.

Target and retained Fishers are averaged over their own sample counts. This
matches the sum of the two task-average losses rather than a sample-count
weighted whole-cache mean. The original V4 local quadratic is

    q(alpha) = g^T alpha + alpha^T H alpha / 2
    H = F_target + F_retained + 0.002 I.

This is a generalized Gauss-Newton/Fisher approximation plus the exact penalty
Hessian. It omits score second-derivative terms from the exact CE Hessian.
The local model's predicted reduction is not a lower bound on the nonlinear
task improvement, and predicted old KL is not an old-NLL retention guarantee.

## Global solution of the declared local problem

Each Fisher is positive semidefinite in exact arithmetic, so the 0.002 identity
term makes H strictly positive definite. With radius R = 0.2 ||W0||_F, the
strictly convex problem over ||alpha|| <= R has a unique minimizer.

If the unconstrained solution -H^-1 g lies in the ball it is the minimizer.
Otherwise the KKT conditions are

    (H + lambda I) alpha = -g
    lambda >= 0, ||alpha|| <= R
    lambda (||alpha||^2-R^2) = 0.

Writing H = V diag(d) V^T gives
alpha(lambda) = -V [(V^T g)/(d+lambda)]. For positive d,

    d ||alpha(lambda)||^2 / d lambda
        = -2 sum_j (V^T g)_j^2 / (d_j+lambda)^3 <= 0.

When g is nonzero the active-radius equation has one nonnegative root, and the
norm tends to zero as lambda tends to infinity. The implementation brackets
with at most the declared multiplier limit and performs 56 bisections. Failure
to bracket, converge, remain finite or meet KKT checks yields refusal.

These KKT conditions prove a global optimum only of this fixed SPD quadratic
inside this fixed direction space and ball. They prove neither a globally
optimal network edit nor an optimum of NDU or market utility.

## Exact represented radius and selection

A finite F32 word is an integer times 2^-149, including subnormals and signed
zero. Let a_k encode each parent word and b_k each candidate word in those units.
Then the represented update satisfies the radius exactly iff

    25 sum_k (b_k-a_k)^2 <= sum_k a_k^2.

Arbitrary-precision integer comparison avoids an epsilon exception around the
20-percent boundary. The proposed F64 solution may be mathematically feasible
while its rounded F32 words are outside the ball. A bounded inward correction
addresses precisely that serialization effect; the final words are checked again.

Four fixed stored-F32 alternatives are scored on dev. The old-task NLL/top-1
retention condition is checked directly before choosing minimum new-task NLL,
then update norm and fixed index. The separate 0.10 target-NLL improvement gate
is reported without changing the selection rule. The held gate remains a later
measurement on sealed bytes, including the unchanged failed seed when present.

The independent driver must verify that selected.f32 equals the winning scored
candidate bytes, that both candidate records commit to that SHA, and that those
actual selected words pass exact radius admission. A score array or a filename
alone does not establish that link.

## Statistical and operational scope

The current historical held set has been seen during earlier research. It is
not a fresh prospective market test, and passing its gate does not authorize
production adoption. Production requires separately authenticated task value,
future evidence and a durable session-wide adaptive-testing budget.

The compiler's per-invocation claim is written before any model work. It records
bounded costs, but does not implement the runtime's owner/quota/effect ledger.
An interrupted attempt remains charged with an unknown exact prefix. A new
candidate is an immutable proposal; applying it, measuring it independently and
restoring the parent belong to the separate owned transaction. No weight edit
or quality assertion is inherited from a different candidate byte sequence.
