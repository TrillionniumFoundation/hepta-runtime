# Confidence-cube arithmetic domain and storage bounds

This is the implementation domain of the independent confidence-cube profile. It does not enlarge the original exact-real or fixed-H factor-F32 profiles. All arithmetic is checked; an unsupported domain is a rejection, never a universal infeasibility claim.

## Signed i128 affine reconstruction

The complete input admission enforces finite F16 W1/b1, non-confidence coordinates of magnitude at most 8192, and a common exact denominator power at most 64. Confidence coordinates are replaced by the complete cubes B=1 and B=2. Set q=24+input_power<=88.

There are 769 fixed products (768 pooled coordinates plus k), one bias, and three free coefficients bounded by B<=2. In real units the absolute sum is at most

`65504 * (769*8192 + 1 + 3*2) = 65504 * (769*8192 + 7)`.

Here `769*8192+7 = 6299655 < 2^23` and `65504 < 2^16`, so the sum is strictly below 2^39. Its scale-q integer is strictly below 2^127. Every partial absolute sum, signed alpha, endpoint, and intermediate product is bounded by this same absolute sum. Checked i128 operations and explicit coefficient/input-cap rejection are retained. A synthetic test checks the extreme q=88 bound and rejects input_power=65 and a coordinate 8193.

## One denominator for all interval accumulation

With K1=1546 and d=2^24-K1, let D1=d*2^126. The exact interval error has numerator

`K1*S_num*2^(126-q)+K1`.

An exact affine endpoint has numerator `endpoint_num*d*2^(126-q)`. The finite-intermediate gate uses numerator `S_num*2^(150-q)+K1` and compares it with Fmax*D1. No floating approximation participates in these comparisons.

All hidden boxes share D1. Their square sums use D1 squared. W2/current exact C share scale 298. The 256-term margin and absolute-value sums accumulate integers first and construct one ratio afterward. The implementation never forms a long chain of unreduced Ratio additions across units.

## 8192-bit integer bound

The exact core has 8192 bits. The following bounds concern the literal unreduced representation, not only the reduced mathematical value. Denominator statements use `denominator <= 2^k`.

| Expression | Denominator exponent bound |
| --- | ---: |
| D1 and readout additive error | 150 |
| H64 squared bound | 300 |
| Absolute base term | 174 |
| Center box margin | 448 |
| Stored matrix radius cap | 28 |
| Reference rounding-error cap | 60 |
| u times editable W norm cap | 44 |
| kappa times C cap | 68 |
| 12(2+u)eta | 174 |
| BA bridge radius after all five terms and division | 422 |
| Candidate C cap | 442 |
| Candidate C cap times H64 cap | 462 |
| Each complete readout error | 810 |
| Matrix margin loss | 449 |
| Final margin after three subtractions | 2517 |

Each ceiling-grid norm routine accepts only caps it can bracket in u64 by checked doubling (at most 2^63). Taking the deliberately loose bound that every norm cap is at most 2^63, the bridge radius is below 2^66 and the candidate cap below 2^67. Affine bounds give all hidden endpoints below 2^41 in magnitude even before the stronger certificate domain |H_j|<=2^32 is tested. The readout/candidate/loss terms and final margin are therefore below 2^134 in magnitude. A final numerator has at most the denominator exponent plus 134 bits. Comparing two final ratios by cross multiplication stays below 2^(2*2517+134), which is below 2^6000 and hence below the 8192-bit limit.

Before norm-cap admission, a general finite F32 product is below 2^256; scale-298 coefficients are below 2^554, and the complete 512-entry squared/error accumulators stay below 2^1122. Multiplication by the largest squared grid precision adds at most 120 bits. These earlier operations also remain within 8192 bits. Nonfinite rounded reference products or sums are rejected before they define a center.

## RNE32 parameter words

The quantizer uses monotonic unsigned positive finite-word order and exact dyadic distances. The output sign is restored afterward, so negative underflow produces negative zero. Exact zero multiplication follows operand-sign XOR. Exact addition cancellation is positive zero, except negative zero plus negative zero. At `2^128-2^103`, the overflow midpoint selects the even next ideal significand, represented as infinity; current center admission refuses that result. No host f32/f64 calculation or truncating integer division is used.

These arithmetic properties establish a conditional expression-profile certificate. They do not prove opaque BLAS/GELU conformance, producer authenticity, or equivalence to the deployed floating-point norm-report filter.
