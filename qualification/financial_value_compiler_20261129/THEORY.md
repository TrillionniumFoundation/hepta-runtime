# Single-observation bounded Huber solution

Let f be the fixed encoded feature, h=(f,1), t the monetary target in 100 USD
units, and R=1/10. The parent head is zero. Consider

    minimize_w rho(w.h-t), subject to ||w||_2 <= R,

where rho(e)=e^2/2 for |e|<=1 and |e|-1/2 otherwise.

Cauchy-Schwarz gives the attainable prediction interval [-R||h||,R||h||].
Every point in this interval is attained by a scalar multiple of h. Huber loss
is nondecreasing in the absolute residual, so the optimal prediction is the
Euclidean projection p*=clip(t,-R||h||,R||h||). Among all heads with that
prediction, orthogonal decomposition gives

    w*=p* h / ||h||^2,
    ||w||^2 = ||w*||^2 + ||w-w*||^2.

Thus w* has the unique minimum norm among objective minimizers. When the target
lies outside the interval, equality in Cauchy-Schwarz also makes the entire
constrained optimizer unique. No neural gradient or iterative fitting is needed.
The bias ensures ||h||>0 even when f=0.

This theorem is about one observed target and a fixed representation. It does
not make the behavior-conditioned training reward an on-policy action value,
identify a counterfactual, or prove profitability. It also does not authorize
raising R. Changing R would change the original model class and evaluation
protocol, and is deliberately excluded.

## Exact admission after storage

Write any finite F32 word as m*2^s*2^-149. For subnormals s=0 and m is the
23-bit fraction. For normals m includes the implicit leading bit and
s=exponent_bits-1. Therefore the radius condition is exactly

    100 sum_i m_i^2 2^(2s_i) <= 2^298.

Each coefficient fits in u64; 769 full-range finite words need fewer than 571
bits in the accumulated expression. Nine u64 limbs suffice. The comparison
admits the final words without relying on a floating-point norm tolerance.
NaN and infinities reject. Numerical rounding toward zero is counted and
bounded; it changes the stored point, whose objective is reported separately.

## Why the sixteen-step example stops short

For ||f||=1, ||h||^2=2. Starting at zero with t=-0.115, every residual stays in
the quadratic Huber region, every gradient norm remains below one, and the
head remains inside the radius. SGD with eta=0.05 therefore follows

    p_(k+1) = p_k + 0.1(t-p_k),
    p_k = t(1-0.9^k).

This explains the documented scalar training result without assuming the
private encoder coordinates. Replaying that private head and measuring fresh
data remain separate work.
