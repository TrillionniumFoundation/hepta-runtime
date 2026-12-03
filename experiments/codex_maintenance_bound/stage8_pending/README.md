# Private maintenance tool scope — stage 8 checkpoint

This is a review checkpoint for the independently built maintenance CLI. It does not activate a provider, change the active experiment manifest, qualify a complete derived CLI, or authorize any model request.

The exact parent source passed the original 402-test gate. Its 5,404 source files (51,322,481 bytes) were copied into an independent directory and checked against source inventory SHA-256 `e6246dedcfe520d66857f2d0387c121db9aa2ab08ef3b731a0d644c50b16b0dc`. The parent evidence is retained at Runtime commit `075c0697ac3bdc3b084dfb8f0c074adc64d578f3`. The upstream remains OpenAI Codex `44918ea10c0f99151c6710411b4322c2f5c96bea`.

## Problem and scope

The actual earlier CLI request retained the eight maintenance MCP definitions, but it also exposed unrelated built-in/hosted tools and dropped parameter constraints. Hiding a serialized declaration alone would leave an executable handler available. This checkpoint therefore constrains the actual private tool registry and verifies the completed serialized request again at the existing inspection-only HTTP ingress.

The private branch is active only after this derived CLI attempts its existing maintenance authority activation. Failed activation remains closed. An ordinary CLI execution continues through the original planner. The frozen cohort, parents, requirement/oracle authorities, native evaluator, model `gpt-6.1-sol`, high reasoning, four feedback rounds, 125,000 full tokens per cell, 16 cells, 2,000,000 aggregate tokens, 1,800-second cell window and 3-second cleanup are unchanged.

## Three reviewable patches

Apply the patches in numeric order to an independent copy of that exact passed parent source. Each patch has a smaller review scope; `manifest.json` records every preimage and result digest.

1. `stage8-1.patch` adds an explicit lossless tool-schema parser. It retains min/max string lengths, array lengths and numeric bounds, then rejects any serialization change or unsupported keyword. The ordinary parser continues its prior compatibility lowering. Property names and JSON enum payloads that happen to contain constraint names are preserved.
2. `stage8-2.patch` binds the complete eight-tool original MCP catalog by canonical SHA-256. It independently checks the actual wire namespace, metadata, function extent, strict/deferred settings and complete schemas at ingress. Original request bytes remain the captured evidence; comparison never substitutes a synthesized request. The native API controls continue to count auth hooks and transports and require zero calls.
3. `stage8-3.patch` registers only eight normal `McpHandler` instances in the private planner. It preserves their original approval, hook and MCP dispatch implementations. A missing, duplicate, foreign or altered MCP authority yields an empty registry and an inadmissible request. Fabricated built-in, hosted, unqualified or foreign tool names cannot resolve to a handler.

The two small test catalog fixtures are the same already frozen public MCP definitions. Their canonical digest is `63dfce5dd077dda88a6b4cc2e47bf7719c5df9a9218d55cde913ccf1c8fa243f`. They add no hidden task/oracle information. The API Bazel compile-data declaration is updated for its new fixture; Core's existing complete compile-data glob covers its fixture.

## Actual results at this checkpoint

The original full `just fmt` command completed with exit 0, empty stdout/stderr and confirmed cleanup. It took 21.309956465 seconds within its existing 1,800 + 3 observer window. The complete source closure contains 5,412 files; unrelated parent files were required to retain their exact bytes. Source preparation and Git-index costs are recorded separately in the original reports.

The original project `just fix` command is running as a separate owned job against this new source. No project test or full workspace result is claimed here. If lint changes this snapshot, those bytes and their subsequent qualification will be a distinct checkpoint; this source is not silently relabeled.

The prior 402/402 result belongs to the parent, not these changes. Every prior HOLD, timeout and observer correction remains preserved. No input-count request or model generation has been made.

## Remaining work

Native compile/project/full-suite qualification, actual no-model CLI inspection, and the frozen original request's high-effort field remain to be demonstrated for this new snapshot. Configuring the request to ask for high effort cannot establish provider support. Complete pre-request count/output-cap/usage support and the frozen model's actual route identity remain separate prerequisites. This checkpoint must not be used to infer paid execution admission.
