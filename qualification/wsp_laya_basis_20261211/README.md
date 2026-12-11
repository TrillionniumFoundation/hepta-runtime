# Bounded basis compiler for the actual Laya adapter

This qualification adds a Rust compiler from a validated 768 × r basis and r coefficients to the actual F32 `model.scorer.3.A` tensor. It connects the result to the isolated model owner's `prepare` method. It does not optimize the coefficients, evaluate economic quality, publish to a running trainer, or change the affine compiler's existing dimension limit.

The current private-ci affine edit compiler admits at most 256 input coordinates. The saved Laya experiment uses a 768-dimensional shared readout and a 64-dimensional orthogonal subspace. The new compiler makes that specific subspace-to-artifact boundary executable without claiming that arbitrary 768-dimensional edits or a cross-repository integration have been validated.

## Code and API

- `src/weight_laya_basis.rs`: validated basis, compile budget, immutable compiled artifact and receipt, and `prepare` integration.
- `src/weight_laya_adapter.rs`: a narrow in-memory safetensors profile for the actual four scorer factors and optional paired ACT factors.
- `src/mcp/weight_basis_support.rs`: in-process access to the existing duplicate-safe JSON parser and exact F32 norm checker. It adds no MCP endpoint.
- `qualification/wsp_laya_basis_20261211/tests/basis.rs`: real-artifact byte compatibility, numerical-budget, parser, identity, and owner transition tests.

The host obtains a `PinnedWeightSnapshot` from `IsolatedWeightOwner::snapshot`, constructs `ValidatedLayaBasis::from_f64_le` with that complete predecessor snapshot, and calls `compile_laya_basis_edit`. The basis is row-major little-endian F64 with 768 rows and 1 through 64 columns. Its pinned SHA256, byte length, finite values, and outward bound on every entry of `VᵀV − I` are checked. The fixed maximum orthogonality error is `1e-10`.

`CompiledLayaBasisEdit` exposes immutable bytes and a receipt. Its `prepare(owner, context, nonce)` method hashes the complete receipt and supplied nonce into the owner's retained evaluation binding, and stages the exact compiled candidate against the full predecessor snapshot. The host must retain the receipt and authenticated input artifacts for audit and replay. Publication still requires `owner.complete` with an independent evaluation authority. The existing host adapter for `VerifiedSelfEvolution` remains source-only and uncompiled across the private-ci/runtime dependency boundary.

Hashes identify bytes. They do not authenticate a dataset, validate how a basis was constructed, or establish that a candidate improves trading quality. The embedding host must authenticate the provenance and freeze the complete evaluation plan, including future-Q recomputation, action decoding, reset semantics, and cost rules. That provenance must also pin the actual token/input byte sequence, serialization order, and numerical environment including kernel/runtime versions. A semantic JSON hash and model hash alone do not establish byte-reproducible cached hidden states.

## Materialization and numerical admission

The supported tensor profile is F32:

| Tensor | Shape |
| --- | --- |
| `model.scorer.1.A` | `[2, 768]` |
| `model.scorer.1.B` | `[4, 2]` |
| `model.scorer.3.A` | `[1, 768]` |
| `model.scorer.3.B` | `[1, 1]` |
| Optional `model.act_head.2.A` | `[1, 64]` |
| Optional `model.act_head.2.B` | `[2, 1]` |

Both ACT factors must be present together. The parser rejects unknown tensors, unsupported shapes or dtypes, duplicate JSON keys, gaps, overlaps, unindexed payload, nonfinite values, a zero shared B, and out-of-profile sizes. The adapter is bounded to 1 MiB and its header to 16 KiB. Offsets are read from the validated header; production code does not hardcode the fixture's offsets.

For coefficients α and fixed nonzero scalar B, the intended change is `δ = Vα`, followed by `A′ = F32(A + δ/B)`. A zero computed change preserves the original word, including the sign bit of zero. Every other artifact byte is copied unchanged, including B and the entire header. The compiler checks untouched prefixes/suffixes and returns a hash of the full output.

There are three explicit budgets:

1. The effective stored change `||B(A′−A)||₂`.
2. The error relative to the mathematical basis projection `||B(A′−A)−Vα||₂`.
3. The raw parameter change `||A′−A||₂`.

The existing exact F32 checker represents each finite F32 parameter as an integer multiple of `2^-149` and sums squared differences in a 576-bit integer. For the effective budget R, the new compiler passes a downward-rounded radius `next_down(R/|B|)` to that checker. This conservatively proves the effective bound; it may reject a boundary case rather than silently enlarge the admissible radius. The separate parameter budget uses the same exact checker.

Ordered binary64 dot products and outward elementary-operation intervals bound the projection and storage error. Componentwise squared upper bounds are summed upward, then compared with a downward-rounded square of the explicit error budget. Diagnostic floating-point norms are reported for interpretation, but do not control the exact effective- or parameter-norm decision. Nonfinite intermediate arithmetic is rejected.

## Actual artifact qualification

`fixture_manifest.json` pins all seven private test inputs. Raw model, basis, and coefficient bytes are excluded from the published branch. Restore the fixtures under `fixtures/` with the exact names and hashes before reproducing the tests.

The known independent Python reconstruction gives these values; the Rust run receipts provide the implementation's measured diagnostics:

| Fixture | Declared effective radius | F32 stored effective norm | Required compiler outcome |
| --- | ---: | ---: | --- |
| direct0 | 0.002 | 0.0019999999996596087 | Accept and reproduce all golden bytes |
| direct1 | 0.42 | 0.4200000000377498 | Reject the strict original radius |
| direct1 explicit byte replay | 0.42000001 | 0.4200000000377498 | Reproduce all golden bytes under this separate budget |

The larger direct1 replay budget is a compatibility check, not acceptance at the original 0.42 bound. Both replay cases use an explicit error budget of `2e-8` and a parameter budget of `1000`; these qualification values are not a recommended production admission policy.

The tests also cover the latest adapter's paired ACT profile, negative-zero preservation under a zero edit, dynamic header offsets, malformed layout/JSON rejection, nonfinite or zero B, unrepresentable F32 materialization, invalid coefficients, incorrect basis identity/orthogonality, changed semantic bindings, changed parent bytes, and stage-versus-publish behavior with stale-version rejection. The test evaluation authority accepts a clearly labelled mechanism fixture; it makes no model-quality claim.

`verify_fixtures.py` independently computes every projection product and sum with Python's exact rational `Fraction` values of the input F64 words. It checks byte reproduction of both golden files, the strict original radius decisions, the native integer squared-norm units, and coverage of the exact F32 error by the Rust outward interval. F32 byte reproduction converts the exact rational updated parameter to binary64 and then packs F32; the norm and error comparisons themselves remain exact rational comparisons.

Validation commands and actual outcomes are recorded under `evidence/`. The full repository test/release matrix is outside this scoped qualification.

## Scope that remains open

This is a bounded, real adapter compiler and isolated-owner integration. It does not edit the 643 MB base model, infer useful coefficients from raw weights, prove global NDU optimality, provide an independent end-to-end quality evaluator, compile the cross-repository typed authority bridge, or install an edit in a live model process. It retains the owner's immediate-predecessor rollback semantics; arbitrary middle-patch removal would require restoring an unaffected prefix and replaying surviving programs with renewed admission, not subtracting an old delta.

## Executed gates

Rust 1.95.0 passed all 9 basis tests, all 8 existing owner regression tests, both runtime library feature checks (all features and no default features), qualification all-target Clippy, native library Clippy, and rustfmt. Both Clippy commands used `-D warnings`. The independent exact-rational check passed for both real edit artifacts. `evidence/validation.json` records exact commands and outcomes; `log_normalization.json` records hashes and suffixes needed to reconstruct raw execution logs from their newline-normalized published forms.

## Frozen-base identity schema v2

The current source requires `WeightBinding.frozen_base`: SHA256 of the complete base artifact, including encoder, scorer, and ACT weights. It is separate from the mutable adapter hash. The host must additionally bind tokenizer/configuration, exact serialization and token/input sequence, and program/numerical environment through the encoder/decoder and frozen evaluation-plan identities. An adapter-only transition cannot change the frozen base.

The actual fixture base identity is `9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204`, covering 643,835,514 bytes. The authorized pocket4 host verified that full-file identity. The owner retains the identity and does not load or store those base bytes. A real loader must still verify its actual base content before using an owner snapshot.

The original published logs in this directory describe schema v1 at their recorded historical commits. They do not validate the new schema. New regression evidence is in `../wsp_frozen_base_identity_20261211/`. Missing `frozen_base` is rejected; there is no implicit upgrade or default base. The genesis domain and basis compilation profile advance to v2, and old owner stores require an explicit host-reviewed migration rather than being reopened under new assumptions.
