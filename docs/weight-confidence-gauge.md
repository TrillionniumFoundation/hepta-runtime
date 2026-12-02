# Confidence-gauge extension: immutable 4324-word base and reversible 49-word tail

This new research profile keeps the existing 85/48/4 source network and its existing MCP handler intact. It authenticates an original lossless 4324-word overlay and a separately prepared neutral 4373-word container. It only edits the appended 49-word Belief head. The current generic Standard patch limit remains 1024; the typed 4324-word capability is not used by this route.

## Public contract

Tool: `weight_artifact_confidence_gauge_guard`.

Profile: `hepta.joint-renewal.confidence-gauge.normalized-policy-delta-guard.v1`.

The strict request has `operation` (`plan` or `roundtrip`), `profile`, `expected_implementation_sha256`, `base_path`, `expected_base_sha256`, `path`, `expected_sha256`, `checkpoint_json`, `expected_checkpoint_sha256`, `candidate_checkpoint_json`, `expected_candidate_checkpoint_sha256`, `worlds`, `maximum_update_l2_norm`, `declared_edit_cost`, and `minimum_net_gain`. Each world contains the exact `public_json` string and `expected_public_sha256`. Checkpoints, public schedules and the complete source containers are authenticated before an artifact is published. The compiled source identity includes the gauge controller, research exporter and shared native policy implementation.

Every original physical, body and Q word must remain identical in the candidate checkpoint. Its B-only difference supplies the appended head; the original B49 words remain in the frozen base. No caller graph, hidden vector, score, error bound, arithmetic expression or claimed certificate is accepted.

The existing request, state-count, numerical-time and MCP response bounds remain in force. The new request is at most 3 MiB, each checkpoint at most 1 MiB, each public schedule at most 16 KiB, with 1..128 worlds, 20000 states per world and 131072 total. Numerical evaluation has a 30-second cooperative deadline. MCP results retain the existing 1 MiB limit.

## Canonical neutral import

The neutral container has one `F64[4373]` tensor named `network.gauge.f64`, with data offsets `[0,34984]`. The payload is all 4324 original network words, followed by a byte-exact copy of original indices `4272..4320` and `4323`, in that order. Inverse recovery targets this neutral 4373-word container.

Metadata has exactly these string entries:

| Key | Value |
| --- | --- |
| base_overlay_sha256 | SHA256 of the complete original 4324-word overlay |
| control_arithmetic_profile | hepta.confidence-gauge.f64-nearest-even.v1 |
| layout_version | immutable-base4324-appended-belief49.v1 |
| original_checkpoint_json | Exact original checkpoint string |
| original_checkpoint_sha256 | SHA256 of that string's UTF-8 bytes |
| schema | hepta.fit53.confidence-gauge-overlay.v1 |

The outer header, metadata and descriptor use lexicographically sorted keys and compact UTF-8 JSON. Pad the header with spaces to a multiple of eight bytes, prefix its u64 little-endian length, then append little-endian F64 payload words. Authentication checks complete canonical bytes and the supplied digest, not just the parsed tensor values. File creation by a native transactional owner is a separate unfinished capability; this route imports an externally prepared neutral file and does not claim to have created it.

## Fixed computation

Each decision State executes the original encoder and all four original heads once. The new head uses exactly the same 48 hidden words, a fixed 48-term native dot product, and then its bias.

For the represented old and new sigmoid beliefs, form the actual native terminal scores `[1-2b, 2b-1]`. Let `C_old` and `C_new` be the maximum of those represented scores, and evaluate `d = C_new - C_old` in the declared F64 order. The candidate scores are `[0+d, Q0+d, Q1+d, Q2+d, 1-2b_new, 2b_new-1]`. The existing legal mask and first-index tie rule choose the action. No real-arithmetic sign or argmax invariance replaces the actual F64 computation. In particular, opposite signed logits do not imply bit-identical sigmoid confidence, and the neutral expression may turn a negative-zero Q word into positive zero.

The new admitted program reuses the complete existing policy Delta guard. It internally reconstructs all positive-support causal States including charge words. Its exact row-normalized stored transition and decoder law is separate from the unchanged raw feature encoder. The full-policy difference intersects the coupled Delta enclosure with independently evaluated candidate-minus-baseline value bands. A changed continuation is allowed if complete downstream values certify it. Negative and unresolved states refuse the proposal.

## Artifact ownership and recovery

Only the tail range `[4324,4373)` can appear in a derived patch. The exact integer interpretation of represented F64 displacement enforces the L2 radius. The actual changed count can be zero, one, or up to 49; zero is allowed only for a read-only Plan.

Roundtrip enters one retained effect owner, calls the existing Standard artifact patch route, authenticates the complete candidate, evaluates the requested cohort, invokes the canonical inverse on pass or ordinary evaluation failure, and authenticates the full neutral bytes again. The original base is reauthenticated separately after recovery. Acceptance requires a passing quality result, exact neutral recovery and preserved original base. The detached caller cannot cancel the retained owner. Process-crash compensation, release qualification and production activation are not claimed.

## Cost semantics

The quality contract is all-state **gross** noninferiority and strict uniform-cohort mean gross gain after the declared one-time edit cost. The appended head adds inference work. Its CPU latency and utility conversion have not been independently calibrated. The implementation never claims all-state **net** noninferiority.

For a given candidate trajectory, an eventual net calculation must subtract the expected sum of incremental per-decision costs and the amortized edit cost. If a state has zero gross gain and its trajectory adds strictly positive cost, all-state net noninferiority fails immediately; a positive pooled mean cannot cure that failure. Conditional skip, shared computation, zero-cost proof or an explicit weaker pooled-net objective would be necessary.

The audit emits body/head call indicators only after those native calls actually return. Terminal-action selection is not used as a substitute for call evidence. Expected visits and symbolic costs can be derived from the authenticated finite graph and those call indicators without another model forward.

## Qualification interface

The optional `weight-confidence-gauge-research` example receives absolute Runtime-config and request JSON paths. It starts no service and changes no live pointer. Its request envelope is `{"kind":"audit"|"raw_plan"|"guard","params":...}`.

`audit` requires a single-world Plan and emits at most 64 MiB of read-only native words outside MCP. Every State includes its serde-JSON key bytes and SHA256, exact hidden49/base-head4/new-logit/score6/confidence3/belief2 little-endian word strings, mask, actions and actual call indicators. The input still consists only of authenticated checkpoints and public schedules. `raw_plan` separately labels the legacy raw-law comparison; `guard` uses the public normalized profile and its original response bound. `--implementation-sha256` prints the compiled gauge identity.

Actual qualification must freeze source, authenticate the base and neutral container, compare all 128 disclosed worlds to the frozen GAUGE_F64 scores/actions word for word, evaluate raw and normalized full-policy guards, and publish only one combined-cohort candidate/inverse pair. The untouched fresh-512 holdout is not a development set. No actual-checkpoint result is claimed by this design or synthetic test source.

## Native equal-hidden determinism

The native Q readout has a fixed 48-element loop followed by one bias addition. It takes no batch size, row position or mutable global state. For any fixed admitted Q147, equal hidden49 words therefore produce equal Q score words in the same native binary and floating-point environment. With the same legal mask, the same first-index action follows. This statement concerns native hidden words and native readout; equality of NumPy hidden arrays or a BLAS batch reduction does not independently establish it.
