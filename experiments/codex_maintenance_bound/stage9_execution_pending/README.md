# Stage 9 execution evidence consumer — pending integration

This is an independent, source-reviewable successor to the inspection checkpoint.
It does not modify source61, its completed 3,426-test five-project gate, its
inspection-only CLI, the frozen v11 control-only maintenance MCP, or the P0
product Runtime. No live token-count or generation request has been made.

## Current evidence

The actual source61 CLI produced a 34,589-byte original request, SHA256
81e065dd42f6718ad5aa85fad062c794241511fc8aab1569807e7192a6ad0571. Its single
mcp__hia_maintenance namespace contains all eight exact schemas. frozen-tools.json
is extracted from those original request bytes, with no schema reduction.
The original inspection remains no-provider-admission: typed auth was
OtherOrUnknown. That result is not standard Responses API support.

The new Python reader only consumes bytes. Its controls fabricate provider
responses explicitly; they are not evidence of network support or real usage.
Version 1 passed all 35 original offline groups on the Mac under durable job
1a23e5bb30f-e37d-6ce5 in 60.6 ms. Its original report and streams are retained.
A subsequent independent review found Python boolean/integer and float/integer
JSON equality was too permissive in the new reader; the production Rust and old
inspection-only guard were not changed or bypassed. Version 2 adds canonical
JSON-type comparisons and receipt integer checks, plus two adversarial groups.
The 37-group successor passed under durable Mac job 1a23e5dbcd1-e37d-6cf2
in 82.9 ms, with zero failures, errors or skips. Two additional old/new causal
controls reproduce the v1 boolean request-sequence and floating-point count
false admissions and verify v2 rejects both. Original report SHA256:
fb8d44c5a454cb0c8a26ae7c59d8e970ea0fbce7b2dfee866e74e15e35ed117a.
All source files are unchanged before and after; no provider or CLI is invoked.

## Integration contract

A future separately identified execution CLI must use the existing Rust
BoundedResponses controller, whose single authority counts the complete input,
fsyncs the full reservation before generation, and requires complete cached-input
and reasoning-output usage before releasing the reservation. The conservative
charge remains input_tokens + output_tokens + reasoning_tokens; cached input is
included within input_tokens, never subtracted. The maximum reservation remains
input_tokens + 2 * max_output_tokens. The original 125,000 per cell / 2,000,000
total / four decision rounds / 1,800 + 3 seconds remain fixed.

Before returning the original buffered SSE bytes to the original CLI loop, that
adapter must persist a delivery receipt and all six original request/response
artifacts. This reader verifies their full bytes against the exact durable Rust
journal prefix and independently recomputes charges. It matches every executable
response.output_item.done to the terminal response.output object. A streamed tool
cannot differ from the terminal, use another namespace, escape the eight frozen
schemas, replay an item or idempotency key, or supply a foreign context.

The future provider MCP must remain a separate versioned profile. The historical
registration, selected parents, public requirements, private oracle authority,
model and budgets remain fixed. The profile must bind its replacement software,
the new CLI image, cell identity and original deadline before use. It must:
- consume only a current completed delivery and its matching original tool name
  and complete arguments;
- persist permit consumption before dispatch, preserving existing same-key
  terminal replay without re-execution;
- update observed model cost from the same canonical journal rather than a model
  argument, guessed zero or separate counter;
- derive feedback-round state from the actual MCP state, and reject a single
  model response attempting more than one maintenance_plan;
- continue to enforce actual source-bound public/hidden oracles, native NDU,
  retained old versions, all failure records and complete non-model cost phases.

A PASS from this reader is only PASS_ORIGINAL_BYTES_ONLY. It does not authorize
generation, authenticate an endpoint or credential, prove a semantic fix, or
establish a whole trial result. Execution-CLI wiring, filesystem custody,
provider-MCP integration and original-loop offline controls are still pending.
The former control-only and inspection-only profiles must continue to reject
provider execution.

## Relevant exact protocol sources

The separately identified source61 patch preserves upstream Codex commit
44918ea10c0f99151c6710411b4322c2f5c96bea. The official protocol function-call fields
include name, optional namespace, JSON-string arguments and call_id:
codex-rs/protocol/src/models.rs, Git blob
46aecb61b97fe1738ff2cb6562c776a47e783c2a, SHA256
882d00aa17a414b417376a86b4c01e5a80d253eeee72b3eecac140433519111d.
The official SSE parser dispatches response.output_item.done directly:
codex-rs/codex-api/src/sse/responses.rs, Git blob
70f96cb855005d577c57fd768062d035cc919b12, SHA256
91c4f9e67b5aeed6de515c1156d26f833e2b51ab09830187498c0e77e37e9c8f.
For this exact namespace profile the new delivery reader requires an explicit
namespace and complete final item identity, rather than guessing a tool alias.

Run the offline controls with the local Python interpreter:
python -B test_execution_readback.py
They require only the standard library and do not import authentication or HTTP
libraries.
