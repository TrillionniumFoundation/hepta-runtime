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
The complete native Rust project gate returned **HOLD**: 402 tests ran,
401 passed, one original resume integration test timed out, and none were
skipped. All four new controls passed inside that same full invocation. The
active revision-six patch and its original 398/398 gate remain unchanged.
Original cell budgets, model, reasoning, task freeze, and provider refusal
are unchanged.


## Original gate evidence

The source was independently cloned without shared objects or hard links, and all 5,389 original upstream file blobs were checked before application. The original complete five-group formatter passed. The unchanged project command ran all of codex-api, codex-model-provider, and codex-exec with the inspection feature, lockfile, and eight test threads.

The test invocation consumed 1,658.109968063 seconds of its original 1,800 second budget. Its ownership cleanup completed in 0.113048137 seconds, below the original three second limit, with no remaining owned processes. Compilation reported 15 minutes 13 seconds; the final test summary reported 186.321 seconds. These nested measurements are not independent costs to sum.

The sole failure was the unmodified upstream integration test exec_resume_last_respects_cwd_filter_and_all_flag. The unchanged nextest configuration performed its original two attempts, which timed out at 60.009 and 60.007 seconds. Neither timeout was enlarged. The complete 114,124-byte stderr and original 34,725-byte gate report are retained under evidence/, with a concise index. The four namespace controls are successful rows 92, 94, 96, and 97 of this same 402-test run.

The earlier preflight HOLD remains recorded separately. It launched no native tests: the observer had incorrectly compared the reconstructed local commit ID with the upstream commit ID. The corrected gate identifies both commits separately and binds their common complete upstream tree and original blobs.

The two Rust files now contain the exact formatted bytes executed by this failed full gate. This evidence does not promote them into the active patch. The full post-test source inventory was not completed after the failing gate, so no complete before/after source equality is claimed. The separately retained stage7a failure is not combined with this result.

The shared machine also experienced substantial I/O pressure during this interval. That observation does not establish the cause of the upstream resume failure. The original test and active CLI interception must be diagnosed before another full qualification run; a selected passing retry cannot replace the failed gate.

No maintenance trial, provider count request, or model generation was started. Missing monetary costs remain null. The eight frozen tasks, ordinary/NDU arms, model and reasoning, 125,000-token cell budgets, two million aggregate tokens, and original 1,800+3 second trial limits are unchanged. The original captured request still has its separately recorded schema, capability, and reasoning defects.
