# Exact scalar core for a two-layer repair bound

This qualification executable checks one algebraic part of a proposed repair
exclusion certificate in native Rust. It is deliberately separate from artifact
ownership, model admission and the installed MCP service. Every output has
`planning_hard_reject=false`, `effect_authority=false` and
`production_admission=false`, including a strictly negative result.

For the seven-price scorer, hold the encoder, LayerNorm, biases and all but four
hidden rows fixed. Let the editable hidden-row perturbation have Frobenius norm
at most `Ru`; let the full readout perturbation have L2 norm at most `Rw`.
For the true-versus-competitor pair, global `|GELU'| <= 2` gives the conditional
upper bound

\[
 m' \le m + R_w\|\phi_y-\phi_k\| +
 2R_u(\|w_E\|+R_w)(\|u_y\|+\|u_k\|)
 + e_y^{old}+e_k^{old}+e_y^{new}+e_k^{new}.
\]

The first term in the change is the readout edit applied to the old features.
The remaining terms bound the changed hidden features and the joint edit.
`|Phi(x)| <= 1` and `|x phi(x)| < 1` justify the conservative derivative
constant 2. There is no numerical `erf` approximation in this scalar core.
Each of the four error bounds is an absolute implementation-to-real-model
logit error, so their sum covers both margins. All inputs except the old
margin must be nonnegative upper bounds in their declared units.

The checker accepts exact integer fractions and evaluates the entire formula
using `BigInt`/`BigUint`, with cancellation before products. It does not use
floating-point arithmetic, a sign tolerance or a padding constant. Only a
strictly negative upper bound yields `conditional_real_arithmetic_exclusion`.
Zero and positive values are `indeterminate`; they do not prove that a legal
repair exists. The anonymous reference fixtures yield `-231/500` and `9/500`.

## What the checker verifies

The JSON envelope binds the exact UTF-8 certificate bytes and checker source
SHA256. The certificate has one witness per supplied TRAIN32 row, distinct
seven-class action indices, a fixed scope, and two digests referencing external
evidence and its checkpoint/cache/profile/execution bindings. Unknown fields,
duplicate members, negative norm/error bounds, noncanonical or zero-denominator
fractions, duplicated row indices, and oversized inputs refuse explicitly.
Numerators and denominators are limited to 256 decimal digits; at most 32 rows,
512 KiB certificate bytes, 1 MiB envelope bytes and 512 KiB output are accepted.

These digests are bindings, not authentication of the external claims. The
checker **does not** recompute norm profiles, checkpoint tensors, LayerNorm,
GELU, machine traces, stable LoRA factor gauges or floating-point envelopes.
It does not verify that the caller rounded a norm or error bound outward.
Those are explicit unverified fields in its response. In particular, a Float64
diagnostic with arbitrary padding cannot become a machine-level certificate
merely by passing this exact scalar calculation.

The reference Python checker independently uses `fractions.Fraction`. Optional
actual-model scalar reports can be compared locally without putting their
contents in this qualification directory. Such a comparison establishes only
agreement on supplied rational arithmetic. It is not a model-quality gain,
generalization guarantee, or permission to edit or adopt a checkpoint.

## Reproduction

Build with the qualification lock and Rust 1.95.0, then run the anonymous
cross-language check:

```bash
cargo +1.95.0 test --locked
cargo +1.95.0 clippy --locked --all-targets -- -D warnings
cargo +1.95.0 build --locked --release
python3 check.py --binary target/release/hepta-two-layer-bound-checker \
  --output public-result.json
```

`check.py --prepare-only --output request.json` prepares the exact JSON envelope
for a separately recorded native run. `--response native-result.json` verifies
such a run against a fresh independent Fraction computation. The optional
`--private-input` is an explicit path to a research report and never changes a
model. Keep its output private with the source report.

This code is a qualification core, not a newly registered MCP capability or a
planner permission change. Integrating a hard rejection requires independent
execution-domain and trace-bound evidence in addition to this arithmetic.
