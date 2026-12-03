# Real maintenance provider budget audit

## Decision and unchanged experiment

The official Codex 0.144.1 profile is **HOLD before any of the 16 model cells**.
The inspected interfaces do not establish a reliable upper bound on the full
token cost of the largest request already in flight. A post-usage stop or a
successful below-budget run cannot prove that bound. This is a specific gap in
the inspected profile, not a claim that every possible provider interface or
client patch is incapable of enforcing it.

The registered experiment remains eight genuine historical repository tasks,
two arms (`ordinary` and `ndu`), model `gpt-6.1-sol`, reasoning effort `high`,
four adaptive decision rounds per cell, 1,800 seconds of work and three seconds
of cleanup. Each cell has 125,000 tokens; all 16 cells total 2,000,000. Budgets
cannot move between cells. A failed or excessive attempt cannot be replaced by
a selectively repeated cell. Model training exposure remains unknown.

The frozen conservative charge is:

```text
input_tokens + output_tokens + reasoning_output_tokens
```

Cached input remains part of `input_tokens`; it is not subtracted. Reasoning is
retained as the additional registered term even when a provider's output
accounting may already include it. This is the experiment's conservative rule,
not an assertion about invoice arithmetic. Unknown token or monetary costs are
`null`/HOLD, never an invented zero.

## Exact inspected authority

The official annotated tag `rust-v0.144.1` resolves through tag object
`db75c19352d29ef29c17dbcf73a7244f1b1a8d10` to commit
`44918ea10c0f99151c6710411b4322c2f5c96bea`.
The observed installed official Linux ELF is 298,520,624 bytes with SHA-256
`a96f944d1a596dbfb7fdd84f482be5c50e34b04bb371126840d873e4ebf26902`.
Public source inspection is pinned to the commit and file Git blobs below; it
does not assert an independently reproduced build of that ELF.

| Evidence | Exact source and Git blob | Consequence |
| --- | --- | --- |
| Weighted rollout accumulation | [`core/src/rollout_budget.rs`](https://github.com/openai/codex/blob/44918ea10c0f99151c6710411b4322c2f5c96bea/codex-rs/core/src/rollout_budget.rs), `334e9e73a585abf1a1a0ea0cbd5840d195ec6baf`, `record_usage` | Adds weighted output and weighted non-cached input after usage arrives. It does not use the frozen cached-inclusive, additional-reasoning formula. |
| Budget failure timing | [`core/src/session/rollout_budget.rs`](https://github.com/openai/codex/blob/44918ea10c0f99151c6710411b4322c2f5c96bea/codex-rs/core/src/session/rollout_budget.rs), `1ab5afb0fe50aaf5548150f4e6724ebbcbf46fdd` | `SessionBudgetExceeded` follows `record_usage`; the request that supplied that usage has already incurred cost. |
| Usage ingestion | [`core/src/session/mod.rs`](https://github.com/openai/codex/blob/44918ea10c0f99151c6710411b4322c2f5c96bea/codex-rs/core/src/session/mod.rs), `9339413b3337f6fda665d3428d94af39192ed636`, `record_token_usage_info` | Usage updates drive the rollout-budget check. This supplies observation, not pre-request reservation. |
| Configured limits | [`core/config.schema.json`](https://github.com/openai/codex/blob/44918ea10c0f99151c6710411b4322c2f5c96bea/codex-rs/core/config.schema.json), `fb4d8740ba772fa6d5d0b00ebcf38c376f923a02` | Rollout weights/reminders, context-window and compaction settings exist. The inspected schema exposes no request `max_output_tokens` or full-token in-flight reservation setting. |
| Per-turn interface | [`app-server-protocol/.../v2/turn.rs`](https://github.com/openai/codex/blob/44918ea10c0f99151c6710411b4322c2f5c96bea/codex-rs/app-server-protocol/src/protocol/v2/turn.rs), `af99b4b2e72501c50795df51481f32f11111f0a9` | `TurnStartParams` exposes model, effort and output shape, but no maximum output-token parameter. `TurnInterruptParams` identifies an active turn; interruption does not establish an upper bound on cost already incurred. |
| Goal budget and usage updates | [`app-server-protocol/.../v2/thread.rs`](https://github.com/openai/codex/blob/44918ea10c0f99151c6710411b4322c2f5c96bea/codex-rs/app-server-protocol/src/protocol/v2/thread.rs), `367a4a64c8f22552ecb964b9af07a4b81ab097a2` | Goal budget state and token-usage updates do not supply a verified per-request maximum in this audit. |
| CLI usage fields | [`exec/src/exec_events.rs`](https://github.com/openai/codex/blob/44918ea10c0f99151c6710411b4322c2f5c96bea/codex-rs/exec/src/exec_events.rs), `078a876ef488efd9b17016ad50df360eb9b6fa67`, `Usage` | All four input, cached input, output and reasoning output fields are present. Missing reasoning must not silently become zero. |
| CLI zero and cumulative behavior | [`exec/src/event_processor_with_jsonl_output.rs`](https://github.com/openai/codex/blob/44918ea10c0f99151c6710411b4322c2f5c96bea/codex-rs/exec/src/event_processor_with_jsonl_output.rs), `fb9325e5b9a57384440bee8cc0bd187e7edfc8bc`, `usage_from_last_total` | The JSONL completion uses cumulative thread totals. If no token-usage notification arrived, the implementation returns default usage. An isolated all-zero completion therefore cannot certify zero spend. Cumulative snapshots must not be summed as independent requests. |

The existing fresh-Agent driver independently describes its limit as observed
after execution. It is not used as evidence of a pre-request bound here.

## Executable accounting and refusal

`tools/hia_maintenance_provider_budget.py` records this exact profile's
non-admission. It can inspect retained official JSONL bytes without launching
any process or reading credentials. It retains raw usage snapshots, the event
bytes' hash, failures and observed overruns. It does not clip an overrun to the
budget, subtract cache, merge another thread, or allocate unused tokens from
another cell. Incomplete counters, reversed cumulative counters and ambiguous
default-zero usage stay unknown. A known partial amount after a failed attempt
is still retained; it is not treated as complete total cost of that attempt.

Even an entirely observed amount below 125,000 remains HOLD for provider
admission. The accounting parser cannot retroactively reserve the request that
produced the observation. `tools/hia_maintenance_mcp.py` separately refuses
`origin=provider`, so a caller cannot enable the model campaign by presenting a
plausible accounting report.

The boundary controls use explicit fixtures, not model requests. They exercise
cache accounting, additional reasoning, missing fields, default zero,
cumulative snapshots, budget overrun, failed attempts, duplicate fields and
continued non-admission. They do not claim a provider honored any token bound.

## Remaining implementation question

A successor may inspect or patch the exact official Responses request path to
serialize a supported output cap and reserve the complete request's input and
reasoning upper bound before sending it. That work must establish all of these
conditions before any real model request:

1. The cap reaches the actual selected model/provider request, including
   retries, compaction, continuation and transport fallback, rather than only
   an outer CLI counter.
2. The input bound covers instructions, tools, accumulated conversation,
   cached input and any billed generated context. A character estimate or a
   configured context-window name alone is not that evidence.
3. The permitted output and reasoning bound uses the original conservative
   accounting and leaves no unknown larger in-flight charge after cancellation.
4. Every request reserves against the same cell's remaining 125,000 tokens;
   concurrent or retried requests cannot independently spend the same reserve.
5. Both arms use the identical independently named derived CLI binary, hash
   and profile. No derived result is labelled as the untouched official CLI.
6. Serialization, stopping, missing-usage and failure controls run without a
   model first. All real failures and spent cost remain in the final ledger.

No OAuth data is read or copied by this audit. No credential proxy, model
probe, model substitution or expanded budget is used to work around the gap.

