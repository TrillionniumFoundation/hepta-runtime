# Clipped exp and Belief score compatibility, 2026-11-30

The newly built Rust primitive exactly matched the pinned NumPy 2.3.5 AVX512_SKX exp path on all frozen public controls and all 72,374 previously sealed original GEN Belief logits. The earlier complete native pipeline remains a recorded failure until the new complete executable is independently integrated and observed.

| Frozen set | Values | Exact q differences | exp differences | Belief differences | Two-score differences |
|---|---:|---:|---:|---:|---:|
| Public reduction boundaries, adjacent words, signed binary powers and extremes | 99,126 | 0 | 0 | 0 | 0 / 198,252 |
| Original five-parent, 160-graph GEN logits | 72,374 | 0 | 0 | 0 | 0 / 144,748 |

Fresh NumPy and repaired native scores both exactly equal the previously sealed original score words. The retained old native baseline still has precisely 2,710 unequal score words. Those failures affect two Belief score columns in 1,355 states; its maximum absolute difference is 4.440892098500626e-16 and its maximum ULP distance is 8,388,608 because scores can cancel near zero. No tolerance was relaxed.

## Why the repair is necessary

The original model uses `1/(1+exp(-clip(logit,-700,700)))`. Rust's host exp and NumPy's selected vector exp need not return identical words. The original SVML fast path starts with a fused operation rounded toward zero, then uses a specific table and sequence of nearest-rounded fused and unfused operations. Replacing every operation with a nearest-rounded multiply-add would therefore not preserve the implementation.

For the clipped finite domain the first result lies in one positive binary64 binade with spacing 1/16. Its exact directed-rounding result can be expressed with `q = floor(16*x*L)`, where L is the exact original binary64 log2(e) constant. The native port obtains q from the exact 53-by-53-bit significand product in a checked u128 and applies true floor for negative arguments. The remaining operations and table words follow the pinned assembly. `delivery/qualification/renewal_numpy_exp_compat_20261130/README.md` gives the domain proof and exact arithmetic sequence; the source/vendor files preserve the original evidence.

This is compatibility with the pinned implementation on the clipped domain. It is not a correctly rounded mathematical exp guarantee, an all-finite-input exp implementation, or floating-point exception-flag/errno equivalence. Round-to-nearest arithmetic and gradual underflow are admitted explicitly.

## Reproducibility and boundaries

The native source commit is `05b9715e4431d759cc34f1b7d0c9b446670da9e7`, on `qualification/renewal-exp-compat-20261130` in TrillionniumFoundation/hepta-runtime. GitHub Actions run 46355569878 built it with Rust 1.95 and passed formatting, Clippy and three input/domain boundary tests. ELF SHA256 is `faf5a384b7be5454647371e7ef3dbd8ccdea50bc098df2a5317b1bb1ba52d0fd`. The earlier formatting-only failure and its complete logs are retained; it ran no scientific evaluation.

The experimental protocol and driver were committed before evaluation at `e543bcc3c070c17367f5aedfa519d6e660261433`, independent branch `qualification/renewal-exp-observable-20261130`. Protocol SHA256 is `0c303dc754be97e88d5229b984b0915c050e6fc21f406e93bccded8bacf33c11`. All raw inputs, q oracles, complete native binary responses, complete NumPy references, prior failed scores, logs, build receipts and source pins are retained. Public controls had to pass before the actual sealed logits were evaluated. No input, threshold or program was adapted after these results.

This execution made two native calls over 171,500 words and 161 NumPy exp calls over the same total number of words. It performed no encoder, hidden or head forward, no graph generation, no Bellman calculation, no action selection, no gradient update, no weight write and no model-quality evaluation. It restored a numerical prerequisite rather than improving model quality.

The observable experiment wall time is 0.6185065419995226 seconds, with child CPU user 0.338086 and system 0.244788 seconds, including waited native children; peak child RSS is 53,664 KiB. These are separate from build, input preparation and independent readback costs. The earlier all-GEN observed run cost 23.505384035001043 seconds wall and 23.323087 seconds CPU. An older launch lost during the execution-environment reset has UNKNOWN state and UNKNOWN cost, never zero. An exact session-wide total is unavailable.

An independent readback compares every saved native word with the saved references and original frozen two-score stream without calling exp or any model. Its complete receipt is `INDEPENDENT_READBACK.json`.
