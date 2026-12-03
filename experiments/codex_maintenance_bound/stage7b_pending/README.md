# Namespace count adapter — stage 7b pending qualification

This directory contains a two-file successor to the active revision-six
`codex-api` counting component. It is based on Runtime
`76590ec2235b76638c618c2f1fa6477bf56ceca2` and official Codex
`44918ea10c0f99151c6710411b4322c2f5c96bea`. It does not incorporate the
separately retained, unqualified stage7a controller.

The original 39,120-byte inspection request remains unchanged and HOLD.
This change does not qualify its null reasoning, builtin/hosted tools, or
altered MCP schemas. It also does not authorize a provider or launch a count
or generation.

The public [Responses input-count contract](https://developers.openai.com/api/reference/resources/responses/subresources/input_tokens/methods/count)
accepts namespaces containing explicit function/custom tools. Official
`codex-rs/tools/src/tool_spec.rs` at the frozen commit serializes a namespace
as a first-class tool. The previous experimental counter accepted only flat
functions/custom tools, so it refused that normal envelope before the
separate capability and schema checks could be resolved.

The successor permits exactly the namespace fields `type`, `name`,
`description`, and `tools`, with a nonempty name and member list. Members
must be explicit function/custom leaf tools. Nested namespaces, hosted or
unknown tools, malformed envelopes, and the existing external-context
references still fail before counting. Count and bounded-generation bodies
retain the namespace, descriptions, complete schemas and custom grammar
without flattening or replacing them.

Four new controls cover complete request preservation, hosted/nested tool
rejection, malformed/extended envelopes, and hidden context references.
Their native Rust project execution is pending at this checkpoint. The
active revision-six patch and its original 398/398 gate remain unchanged.
Original cell budgets, model, reasoning, task freeze, and provider refusal
are unchanged.
