# Arithmetic argument for the restricted HIA guard

The argument describes the HIA source's integer computation. The observed machine-code differential qualification supports this implementation on one platform; it is not a formal proof of the entire HIA compiler.

## Decoding a stored F32 word

For a normal F32 value, let `e` be the biased exponent and `M` the 24-bit significand including the implicit leading bit. Its magnitude is `M * 2^(e-150)`. Multiplying by `2^26` gives `M * 2^(e-124)`.

The program first separates the sign and treats either signed zero as zero. It rejects magnitudes above four, which also excludes NaNs and infinities by the unsigned magnitude-word ordering. Any remaining nonzero value with `e < 101` has magnitude below `2^-26` and cannot lie on the grid. For `101 <= e < 124`, division by `2^(124-e)` is allowed only if the significand is exactly divisible. For `124 <= e <= 129`, integer multiplication supplies the exact grid coordinate. The sign is applied only after decoding. The returned coordinate `z` is therefore exactly `w * 2^26`, with `|z| <= 2^28`. The invalid sentinel `2^40` cannot equal a valid coordinate.

This is an exact membership test, not a rounding operation. A smaller finite F32 value is rejected rather than quantized, and the input parameter words are never changed.

## Bounds before arithmetic

Dimension checks restrict `1 <= n <= 8` and `0 <= m <= 8`. The norm budget is decoded only after its highest byte is bounded; the intermediate read is below `2^60`, and the resulting value must be at most `2^59`. Target encodings validate their upper bytes before reading, so their intermediates are below `2^36`; subtracting the fixed offset gives targets between `-2^34` and `2^34`. Active coefficient encodings are checked before multiplication, yielding integers in `[-8,8]`.

For accepted values:

\[
\sum_{j=1}^{n} z_j^2 \le 8(2^{28})^2=2^{59},
\]

\[
\left|\sum_{j=1}^{n} c_j z_j\right|\le8\cdot8\cdot2^{28}=2^{34}.
\]

The difference between such a sum and a permitted target has magnitude at most `2^35`. Every product, partial sum, absolute value and metric therefore fits signed 64-bit arithmetic. Byte writes divide nonnegative metrics by 256; signed division conventions cannot change their values. Buffer accesses are bounded by the checked dimensions and fixed layout, in addition to the compiler's borrowed-buffer checks.

## The budget comparison is exact

Since `w_j=z_j * 2^-26`, the real squared norm is the integer `N=sum(z_j^2)` times `2^-52`. For an exactly specified nonnegative real budget beta,

\[
\sum_j w_j^2\le\beta
\quad\Longleftrightarrow\quad
N\le\lfloor 2^{52}\beta\rfloor.
\]

The caller may supply that compiled integer only when it lies in the supported budget domain. The kernel does not receive an approximate floating-point beta. Linear equalities are similarly multiplied by `2^26`; the computed maximum absolute residual is zero exactly when every declared equality holds for the stored real-linear map.

## What this does not imply

The result is about a fixed small vector and its explicit linear constraints. It does not certify the origin of the input bytes, a LoRA effective-matrix expansion, a nonlinear graph, the order of F32 dot-product operations, a decision threshold or a trajectory-level NDU result. Those require their own bindings and validators. A caller-provided buffer that encodes a different circuit is a different problem even if this guard returns zero.
