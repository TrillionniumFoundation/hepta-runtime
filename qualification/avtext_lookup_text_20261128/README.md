# Fixed AVText lookup text evaluator

This isolated research crate implements the actual six-layer lookup AVText text path in Rust. It does not change HeptaRuntime's MCP authority, SmallHCSN profile, parameter limits, or transaction code. No Python, Torch, BLAS, autograd, model subprocess, or system math-library call participates in its neural forward. The scalar square root uses Rust's hardware/compiler operation. The remaining transcendental kernels are pinned pure Rust libm code with upstream notices retained.

## Closed input and mathematical contract

The binary accepts one bounded, explicit input packet containing exactly 126 named F32 tensors, 813,139 words, and the original 72 by 12 token IDs. It validates the entire packet SHA, the parent PT and reference-source identities, every name/order/rank/shape/value count, finiteness, the independently reconstructed actual-word digest, and the original token digest. The fixed vocabulary has 60 entries; hidden width is 96, with six layers and sixteen four-atom groups. Audio and visual tensors are included in identity validation but never executed by this text profile.

Each group retains four survival masses, a refractory mass, boundary mark, two analytic value channels, and a six-coordinate content memory. A current hit enters the refractory state; its reset mass enters on the next tick. Five features per group are ordered as boundary mark, hit flow, active mass, and the two analytic value channels. The experimental graph replaces active mass by a conditional next-step, zero-shift hit query. Its compiled coefficient is zero, so this replacement adds no predictive ability.

The reparameterization folds `flow * w_flow + active * w_active + bias` using the ideal conservation identity `active + flow = 1`. Its stored F32 changes are computed with F64 intermediate sums and a single F32 conversion. Complete finite-cohort forward comparisons measure rounding effects. They do not prove universal F32 equivalence.

## Scalar numerical implementation

`src/math` is adapted from `rust-lang/compiler-builtins` commit `dd361f6d6de551a4f41db023fbc19ac7419e272a`, specifically its `libm` implementations of `erff`, `expf`, `expm1f`, `tanhf`, and `log1pf`. `UPSTREAM_SOURCES.json` binds the exact original bytes and URLs; `upstream/LICENSE.txt` and original file notices are retained. Changes remove unrelated dispatch/instrumentation macros and unused `erfcf`, preserve polynomial evaluation order, and restrict the private scale helper to the normal exponent range reachable from `erff(|x| < 6)`. The helper is not a general-purpose `scalbnf` replacement. Style lint allowances apply only to this retained numerical source.

GELU uses `(0.5*x)*(1+erf(x/sqrt(2)))`; it does not substitute the optional tanh GELU formula. Numeric `erf` itself is a finite-precision approximation. A sealed 65,575-row scalar grid and branch-neighbor control compares the actual release binary to the original NumPy/SciPy F32 operations. Observed maximum errors are 5.96e-8 for `erf`, 2.38e-7 for GELU, 5.96e-8 for `tanh`, and 8.94e-8 for the physical `log1p(0.3*tanh(x))` composition. These are finite controls, not global rounding proofs.

The qualification-only SHA-256 helper follows FIPS 180-4 section 6.2. It is checked against standard known-answer vectors and Python/hashlib over 23 fixed lengths including padding boundaries and one million bytes. Production integration should retain the runtime's existing `sha2` implementation.

## Validation and scope

Eleven small Rust tests cover SHA-256 vectors, scalar identities, matrix orientation, normalization, lookup endpoints, fixed shapes, and delayed reset. Sixteen additional parser-negative cases exercise exact error paths, including nonfinite/changed actual tensor words, wrong source/clock/cohort, truncation, extra bytes, and SHA mismatch. They execute zero neural forwards.

The separately sealed native experiment performs five fixed complete text forwards: original parent, correct reparameterization, missing-bias negative control, wrong-flow-sign negative control, and restored original graph/weights. It compares all baseline layer states and hidden activations, final outputs for all arms, and all twelve edited tensor byte arrays against already saved independent NumPy results. It separately compares to the older archived original preprojection reference. No candidate or threshold is selected using these results.

Restoration here means in-process original tensor/graph re-evaluation with actual word hashes and bitwise output equality. Native durable multi-tensor publication, crash recovery, raw audiovisual execution, held-out task gains, and trading returns remain separate qualifications. The 72 text prompts were already observed in the research.

## Reproduction

Use Rust 1.95 on the qualified Linux x86-64 target. This crate has no third-party Cargo dependencies and builds offline. Its binary has `validate`, `math`, `digest`, and fixed five-arm `run` commands. Inputs and outputs are explicit files; `run` and `math` outputs use create-only writes. The model runner is launched by `run_qualification.py`, which verifies source/binary/input/control/golden pins, applies a 512 MiB address-space cap, 110/115 s CPU limits, and external 120 s wall timeout with bounded group termination. The controller preflight and final result write are outside the native process limit and are reported separately.

Private checkpoint packets, original outputs, and receipts stay under the ignored `private/` directory. This source directory is suitable for Git; no private weights or task data should be added to a public source commit.

## Shared library and typed runtime derivation

The new library entry exports the same fixed evaluator and profile to the separately
admitted Runtime operation `avtext_lookup_text_flow_fold19008_v1`. Its source and
whole executable identities are new. The earlier PR181 worker artifact and its
private five-forward qualification do not qualify the integrated Runtime binary.
`SOURCE_PUBLISH_MANIFEST_PR181.json` preserves the previous source manifest.

`export_fixed_safetensors.py` is a zero-forward, pure-standard-library format
converter for the exact private `AVTEXTP1` packet. It preserves and reopens every
F32 payload byte and writes the original fixed tokens separately. The packet is
not presented as a safetensors file; the result is an explicitly distinct format
view, with its own complete-file SHA and provenance receipt. The input packet and
outputs remain private and are not part of this source-only publication.

See `qualification/avtext_derived_runtime_20261128/README.md` for the new transaction
scope and outstanding execution gates.
