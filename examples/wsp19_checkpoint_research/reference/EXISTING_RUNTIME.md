# Existing Runtime capabilities and this HIA increment

Inspected source baseline: `71cd458a91e8e963c616c0cbe1512ca48743e53d`, before the research commits in this branch. This inventory is a source and currently advertised interface audit. Historical qualifications remain historical; this review did not rerun their full Rust test suites or claim live production adoption.

## The subsystem does not start from zero

The repository already contains Rust model inspection and immutable snapshot sessions, safetensors artifact patching and reverse publication, bounded linear inference, ridge/QR and trust-region planners, finite Bellman and semantic certificates, and a guarded evaluation journal. These are dependencies and prior work, not accomplishments of the present HIA kernels.

| Existing source | Scope established by the interface/source |
| --- | --- |
| `src/mcp/rea_model*.rs` | Bounded GGUF/safetensors parsing and model snapshot identity; no generic circuit understanding |
| `src/mcp/weight_artifact.rs` | Separate immutable candidate and inverse artifacts; authenticates full source bytes |
| `src/mcp/weight_forward.rs` | Bounded F32 linear inference, not the complete transformer or Neuron graph |
| `src/mcp/weight_ridge*.rs`, `weight_trust_region.rs` | Numeric proposals for declared fixed features/objectives; not global NDU optimality |
| `src/mcp/weight_guard.rs`, `weight_guard_journal.rs` | Finite-row scoring/constraints, explicit rejection and verified inverse publication, durable request reconciliation |
| `src/mcp/weight_bellman.rs`, `weight_certificate*.rs` | Declared finite control/constraint operations; correctness depends on the supplied model and semantics |
| `workers/weight/`, `src/mcp/weight.rs` | Pinned resident Python/PyTorch workers coordinated by the existing Runtime job owner |

Useful baseline documentation is [native guard](../../../docs/native-weight-guard.md), [journal extension](../../../experiments/weight/native_guard_journal_20261105/README.md), and [resident worker ownership](../../../docs/weight-runtime/RUST_OWNER.md). The older native-guard document says its evaluator had no durable journal; the later journal implementation and public wrapper supersede that historical limitation. The journal extension documents eight process-kill/restart cases per feature configuration and an eleven-call MCP qualification, but these are its recorded prior tests, not fresh tests of this branch.

The current session advertises `h_rea_inspect_model`, `h_rea_model_session_*`, `h_weight_artifact_patch`, `h_weight_artifact_restore`, and `h_weight_linear_forward`. The patch interface accepts 1–1,024 exact F32/F16/BF16 element replacements in one tensor, bound to full SHA-256 and old bytes, within configured controller roots. Restore creates another artifact; it does not change a production pointer. The source-level ridge, full guard and worker interfaces must not be assumed to be enabled merely because source exists. This audit did not change runtime policy or register new worker profiles.

## What this branch actually adds in HIA

The HIA LDLT kernel performs all seven-dimensional binary64 numerical solving through HIA integer instructions and the pinned software floating-point library. The HIA word-patch kernel performs validated raw binary64 parameter writes and exact inverse restoration. The actual 98-word fit53 candidate is reconstructed from native output with the same complete JSON hash as its already checked host-side candidate.

The host still binds schemas and semantic supports, builds features and optimization constraints, runs the complete model forward and finite-law evaluator, and coordinates artifacts. The existing Rust journal is not thereby rewritten in HIA. A separate HIA FP32 word-patch kernel has now been qualified, including an actual 768-word resident-model adapter tensor: 669 changed words reproduce the recorded target bytes, and the inverse restores all 3,072 bytes. Its 8 successful and 46 rejecting calls are distinct from the binary64 qualification. This closes typed FP32 byte transport for that one tensor, not a complete checkpoint reconstruction, full native model forward, F16/BF16 implementation, adoption or production recovery. See [wsp20](../../wsp20_native_f32_word_patch/README.zh-CN.md).

The natural integration is to preserve the existing authenticated job/artifact ownership and use independently qualified HIA numerical kernels behind that boundary. Replacing an established journal with an unqualified new one would add work without repairing the demonstrated objective, representation or law problems. A fully HIA implementation still needs explicit migration and validation of those remaining responsibilities; it is not complete in this research branch.

## Recovery semantics remain precise

There are three separate facts: exact inverse bytes, durable reconciliation of isolated artifacts, and recovery of an adopted live model. This branch newly checks the first in HIA, while the repository has prior Rust work on the second. Neither is evidence that a live model has been adopted and subsequently rolled back. Removing an earlier program from a chain also requires rebuilding dependent later programs; a latest-patch inverse alone does not prove history-independent removal.
