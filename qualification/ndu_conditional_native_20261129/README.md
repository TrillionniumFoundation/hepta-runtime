# Native exact finite-law conditional compiler

This module adds bounded exact conditional-representation analysis to HeptaRuntime as a pure Rust library API and a stdin/stdout example. It does not expose a new MCP tool, load a model, write weights, access a host, or authorize an edit.

The reference is the frozen Python `conditional_compile_gate.py` in `TrillionniumFoundation/hepta-private-ci`, blob `cd766fe6e2a0ae01957665e61e9b5a30fe9d2291`, 13,083 bytes, SHA256 `a5004b35fd2ca35935828a9d010dabf49d1bfefa9b73efe0524c2f604be307f5`. Its mathematical source is commit `b3fdc981568ab9ce122d2fb569372651e0b4b314`. Native implementation starts from Runtime commit `c1ae4b51f70224a1c75e5c01449d627b959c1dfa`.

## Interface and meaning

`hepta_runtime::mcp::weight_conditional_compile` exports `ConditionalCompileInput`, `analyze`, `run_bytes`, `evaluate_bytes`, and variants accepting a caller deadline.

- `analyze` accepts a typed request, validates its fields, and returns exact finite-law facts. It does not bind an original JSON byte sequence.
- `run_bytes` parses the original UTF-8 request using raw number lexemes, performs the same analysis, and adds the original input byte count and SHA256.
- `evaluate_bytes` encodes a bounded result or the reference-shaped eight-field `DENY` envelope. The example reads at most 65,537 stdin bytes and writes one JSON line.
- Deadline checks are cooperative and honor the earlier of the caller's deadline and five seconds. They cannot interrupt a single integer operation; external process limits are separate.

The compiler centers drivers and target utilities under the declared strictly positive finite law, computes exact RREF ranks, checks observability within the supplied observation cells, and solves nonsingular conditional normal equations. It reports exact rational coefficients, residuals and, when admitted by the dimension bound, mathematical residual basis columns. Every add/subtract/multiply/divide uses the reference order and operation accounting, including operations involving zero.

A formal coefficient result is conditional on the supplied law and partition. It does not verify their provenance, solve a shared neural parameter head, identify checkpoint tensors, establish global stochastic FBSDE optimality, or demonstrate external efficacy. Those authority fields remain false or `UNAVAILABLE` on every applicable result. Model-forward, training and checkpoint-mutation counts remain zero.

## Finite native profile

| Bound | Value |
| --- | --- |
| Original raw request | 65,536 bytes |
| Encoded result | 1,048,576 bytes, excluding a CLI newline |
| Support | 2–32 positive atoms with exact mass one |
| Driver coordinates | 1–4 |
| Target coordinates | 1–8 |
| Input rational | Canonical numerator/denominator, each at most 80 bits |
| Rational string | At most 30 characters |
| Normalized intermediate | Numerator/denominator at most 16,384 bits |
| Explicit arithmetic operations | At most 200,000 |
| Native cooperative deadline | At most five seconds |

Bare integers are parsed directly into `BigInt`; admitted integers above `u64` never pass through `f64`. Boolean scalars, decimal/exponent tokens, noncanonical fraction strings, duplicate or unknown schema fields, noncontiguous observation labels and nonobservable targets are handled explicitly. Numeric `-0` has the Python integer-zero meaning; string `"-0"` is rejected. Objects in scalar positions remain raw until rejection, so duplicate fields cannot be silently collapsed into an accepted scalar.

The native deadline and output cap are extra bounds on the native API. The finite control suite checks its frozen admitted requests and refusal classes; it is not a proof of equivalence for every possible JSON input or of identical exception wording outside that suite. Exceeding the output bound is fail-closed and is not a model result.

No dependency is added. The implementation uses the already locked `num-bigint`, `serde_json` raw-value support, `serde`, `sha2` and `anyhow`.

## Validation and source custody

The initial seven Rust files are preserved in commit `0929e5fda1ae6279eed33d23f617d49038d0c403` and `INITIAL_SOURCE_MANIFEST_V1.json`. The source-only preparation workflow used Rust 1.95.0 to format them and ran the existing canonical ledger assembly and normal `check-mapping` command. Its original complete diff, tool versions, result and artifact-byte custody record are under `source_preparation/`.

That preparation succeeded without compilation, native-analyzer execution, an old Python unittest rerun, a model forward or a training step. It changed only the mapped identity of `src/mcp/mod.rs` and the corresponding aggregate source hash. All 229 prior tool rows remain unchanged and all remain unqualified; the pure compiler is not attributed to an MCP route which does not call it.

The implementation has eight new Rust unit controls. Standard repository CI remains unchanged and must run the locked all-target check, Clippy and isolated tests in both feature configurations, plus its existing release and integration gates.

The separate finite cross-language gate uses 32 fixed inputs, one Python invocation and one native invocation per input, with complete original stdin/stdout/stderr and process receipts. Legal results must match every field, exact arithmetic count and optional-field absence. Refusals must match the predeclared reason class as well as the exact authority envelope. The native example is built with `--locked --release --no-default-features`; its complete ELF hash, source revision, toolchain and Cargo identities are recorded before that batch. Standard CI separately covers both feature configurations.

The gate is new implementation qualification. It does not rerun the old ten Python unittest methods or use any checkpoint, historical state array, development/held rows, labels, market data or production service.

At this source freeze, source preparation is complete and compilation and the 32-case batch have not run. Consult the actual source-bound CI records for their subsequent outcomes; this document does not substitute for those results.
