# Analytic boundary and global policy value in the admitted reference law

Let alpha > 0, ell >= 0, K > 0, rho > 0, sigma > 0, and d > 0.
The active process is Brownian motion with drift mu, reward alpha*y - ell,
and an intervention pays **minus K**. After intervention the active process
restarts at fixed a following d units of paused dynamics and running reward.

Define

- s = alpha/rho;
- kappa = (mu + sqrt(mu^2 + 2*rho*sigma^2))/sigma^2 > 0;
- eta = exp(-rho*d);
- p(y) = s*y + alpha*mu/rho^2 - ell/rho.

For negative mu the equivalent kappa = 2*rho/(sqrt(...) - mu) is numerically
more stable. The continuation solution with lower boundary b is

V(y) = p(y) + (s/kappa)*exp(-kappa*(y-b)), for y > b.

Its derivative is s*(1 - exp(-kappa*(y-b))), so smooth pasting at b is exact
in symbolic arithmetic. Value matching at intervention requires

R(b) = p(b) + s/kappa + K
       - eta*(p(a) + (s/kappa)*exp(-kappa*(a-b))) = 0.

## Existence, uniqueness and numerical error

For b < a,

R'(b) = s*(1 - exp(-rho*d - kappa*(a-b))) > 0.

Thus the original strict bracket R(a-8) < 0 < R(a-0.0001) admits exactly one
root. Neither a failed bracket nor out-of-domain parameters authorize clipping
or expanding the model's domain.

On this bracket,

m = s*(-expm1(-rho*d - kappa*0.0001)) > 0

is a lower derivative bound. The mean value theorem gives
|b_hat - b_star| <= |R(b_hat)|/m in exact arithmetic. Computing that expression
with ordinary F64 does not account for rounding error in R or m; the implementation
explicitly calls it a numerical estimate. A rigorous interval bound would require
directed rounding or an independently validated arithmetic enclosure, not a
larger unexplained tolerance.

A stable residual expression used in the implementation is

R(b) = (1-eta)*p(a) + s*(b-a)
       + (s/kappa)*(-expm1(-rho*d - kappa*(a-b))) + K.

## QVI and global policy verification

Set C = eta*V(a) - K, and V(y) = C for y <= b. Value matching makes V continuous;
smooth pasting makes it continuously differentiable. Above b, V solves

mu*V' + (sigma^2/2)*V'' - rho*V + alpha*y - ell = 0.

For y > b its derivative is positive, hence V(y) >= C. Below b the intervention
obstacle is attained, and the continuation operator is

alpha*y - ell - rho*C
<= alpha*b - ell - rho*C
= -(sigma^2/2)*s*kappa < 0.

Both regions therefore satisfy max(LV - rho*V + reward, C - V) = 0.
The value has at most linear growth and the discounted Brownian growth term
vanishes in the verification limit. The refractory interval d > 0 precludes
infinitely many interventions in finite calendar time. The usual stopped
supermartingale argument bounds every admissible intervention policy's expected
discounted reward by V; intervening at the first downcrossing of b achieves
equality. This proves global policy optimality **within this fixed known law**.

This argument is not a claim about a learned belief or transition model, a
two-sided Call/Put controller, a coupled asset portfolio, arbitrary NDU utility,
or empirical financial profit. Changing the reset rule, allowing reward or state
evolution during refractory time, or replacing the affine reward requires a
different equation and verification argument.

## What this contributes to weight-space work

The boundary may be computed directly whenever a model component's semantics
really match this law. It supplies an exact objective reference against which
learned thresholds and value outputs can be diagnosed, and removes a redundant
gradient-fitting subproblem from a future native planner.

It does not by itself establish a safe parameter map into the current HeptaTrader
checkpoint. That requires identifying the actual tensor, causal state and
units, preserving all coupled outputs, measuring the complete policy value,
and retaining automatic inverse/rollback. The shared-head and Renewal studies
remain separate empirical tasks.
