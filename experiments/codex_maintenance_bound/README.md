# Experimental Codex request accounting: no provider admission

This is a minimal, separately identified patch to the complete public
`openai/codex@44918ea10c0f99151c6710411b4322c2f5c96bea` tree
`6c4d9c247f20ef879c8572eec76798edf9e96425`. It does not modify the installed
official Codex 0.144.1 binary, shared product R5, or any provider credential.
The maintenance MCP still rejects every `origin=provider` cell.

## Implemented boundary

The new private Rust module preserves the frozen `gpt-6.1-sol` / `high`
request identity and the original 125,000-token cell limit. It produces an
explicit complete input-count body, rejects external mutable context and hosted
tools, and adds an exact output cap to the same generation input. A cell holds
`I + 2M` tokens before generation, where `I` is the complete input count and
`M` is the maximum generated output. Under the documented standard Responses
contract, generated reasoning is included in output, so the experiment's
conservative `input + output + reasoning` count is bounded by that reservation.

The sixteen controls cover exact serialization, cached input, additional
reasoning, exhausted/overflowed budgets, unknown input counts, hidden context,
model/effort substitution, unknown hosted tools, missing/default-zero usage,
provider bound violations, stale and foreign completions, dropped requests
and concurrent reservations. A reservation belongs to one in-process cell;
identical requests in two cells cannot refund each other's spend.

Unknown or invalid usage keeps the entire reservation held and halts further
requests. Observed raw data is not interpreted as zero. This accounting module
does **not** authenticate a route, call the count endpoint, launch generation,
parse a live provider stream, or persist a crash-safe launch journal.

## Provider contract and remaining integration

[The public input-token endpoint](https://developers.openai.com/api/reference/resources/responses/subresources/input_tokens/methods/count)
counts the request inputs without inference.
[The standard Responses output cap](https://developers.openai.com/api/reference/resources/responses/methods/create)
covers visible output and reasoning. These facts establish a conditional
construction for the standard API route; they do not establish support on the
current Codex ChatGPT route.

[Sign in with ChatGPT preview limitations](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations)
list `max_output_tokens` as unsupported. The original CLI uses a distinct
`chatgpt.com/backend-api/codex` route. That route has not been tested here for
this capability and is not admitted by analogy.

Before a derived client can admit a provider request it must bind the actual
resolved auth mode and final authenticated request bytes, obtain a count for
those same inputs, reserve before every possible generation attempt, retain
complete raw usage, and stop every unreserved retry. WebSockets, remote
compaction, memory summarization and other model paths must be covered or
explicitly refused. A durable per-cell journal must prevent resetting the
allowance after interruption. The same derived binary and profile must be used
by both arms. None of these integration obligations is represented as complete
by a pure accounting test.

## Reproduction and retained authoring attempts

`apply.py` checks every actual file, executable mode and symlink in all 5,389
upstream members before applying the three-path patch. The applied bytes must
match `manifest.json`. Run it only on a clean independent checkout:

```sh
python experiments/codex_maintenance_bound/apply.py --source /path/to/codex --output /path/to/application-evidence
cd /path/to/codex/codex-rs
just fmt
just test -p codex-api
```

The original upstream AGENTS instructions apply. The independent workflow
executes the original formatter and project test entry points; it has no model
invocation or access to the user's provider credentials.

The Desktop exact source was fully checked before patch authoring. Original
source-fetch timeout, omitted Git-ignored tracked files, missing `uv`,
oversized public release metadata and public package-download timeouts remain
recorded under `codex-bound-public-44918-v1/stage1-controls-v1` through
`stage1-controls-v5` and their durable jobs. Rust/just/Bazel formatting ran;
the Python formatting groups remain incomplete until the actual pinned
dependency is available. The original project test was started as job
`1a23a2c3d86-e37d-272c`; its terminal evidence must be checked rather than
inferred from this source checkpoint. Model requests remain zero.
