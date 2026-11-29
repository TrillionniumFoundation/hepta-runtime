# Direct compilation of the separate Laya monetary readout

The existing financial readout is a frozen 768-dimensional normalized encoder
feature followed by a new zero-initialized linear head and bias. Its current
training function takes sixteen SGD steps with learning rate 0.05, unit Huber
loss, and an absolute head norm limit of 0.1. This isolated Rust implementation
solves the **single-observation** problem directly under the original radius.

## Concrete restriction

With augmented feature h=[f;1] and ||f||=1, every allowed head satisfies
|100 w.h| <= 100 * 0.1 * sqrt(2) = 14.142135623730951 USD. Targets in the original
profile can lie between -800 and 800 USD. A target beyond that attainable
interval cannot be fitted by repeating training inside the same zero-parent
radius. This is a restriction of this separate head, not a claim that every
HeptaTrader value mechanism has this limitation. A production source identity
and actual current head must still be bound before attributing it to a live job.

For the documented -11.50 USD single observation, the unbounded minimum-norm
head is already feasible. Its norm is 0.115/sqrt(2)=0.08131727983645297.
In real arithmetic, sixteen steps of the existing non-clipped quadratic-region
SGD give -11.5*(1-0.9^16)=-9.369026782820383 USD, consistent with the published
approximately -9.37 USD. One direct projection reaches the observed target.
Matching that example is an in-sample arithmetic result, not generalization.

## Implementation

- Require a finite 768-coordinate feature with squared norm at most 1.00001.
  The small allowance admits numerical normalization error; the formula uses the
  actual norm, including zero or small normalized inputs. For this numerical
  admission allowance the uniform USD bound is 10*sqrt(2.00001), approximately
  14.142170979; the tighter 14.142135624 figure assumes exactly unit features.
- Preserve the existing scaled target range and decimal norm radius 1/10.
- Compute the minimum-norm continuous solution using the augmented feature.
- Cast to F32 and independently compare the exact stored squared norm with 1/100.
  Up to four bounded componentwise steps toward zero may repair rounding
  overshoot. Failure rejects the proposal.
- Report continuous and stored predictions separately. F64 calculations are
  numerical evaluations of the formula; the F32 candidate is not advertised as
  the exact real-arithmetic optimum.

No model is loaded or written. No encoder, gradients, optimizer, network,
selection, trading, production activation, or modified radius is involved.
Multiple observations require their own coupled constrained solve; sequential
single-row overwrites are not implemented and would forget earlier rows.

Run on Rust 1.95.0:
`cargo test --locked --offline --all-targets`
and `cargo run --locked --offline --release`.
The CLI uses a synthetic unit feature and the public scalar example. It is not a
replay of the private 768-vector or of the original checkpoint's exact F32 bytes.
Nine tests cover the analytical reference, saturation, bias-only geometry,
dense/subnormal inputs, one-ULP radius overshoot, invalid inputs and 30
independent arbitrary-precision near-radius summation cases.

## Source

The examined upstream revision is
[heptatrader ffec655e](https://github.com/TrillionniumFoundation/heptatrader/tree/ffec655e69c610e0c4af41c00e3565e84edeb940).
See [the actual training and pooling code](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/financial_value_train.py),
[the value profile](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/financial_value_data.py),
and [the original single-reward report](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/FINANCIAL_VALUE.md).
