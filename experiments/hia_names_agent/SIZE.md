# Ask for smaller HIA products

[size_server.py](size_server.py) adds `hia_select_smaller`. A request
must specify `goal: "whole_product_bytes"`. An agent can submit one or
two independent proposals against the same source. A proposal is a
list of 1 to 16 `function`, `block` and `output` selections accepted
by [the swap checker](COMMUTE.md). Each proposal must pass the exact
source and whole Core checks. The tool keeps the original on a tie
or a regression.

## Start

Use [the whole-module setup](WHOLE.md). Set `AUTHOR` to the matching
Hepta `experiments/hia_author_agent` containing `size_preview.py`,
`commute_size.py`, `size-example.*` and `size-agent-example.json`. Keep
the frozen 586d7e1 Python package and all existing tools. No new
executable is needed.

```bash
set -euo pipefail
python3 -IB size_example.py "${args[@]}" --transport json
python3 -IB size_example.py "${args[@]}" --transport mcp
printf '%s\n' '{"tool":"hia_select_smaller","arguments":{}}' |
    python3 -IB size_server.py "${args[@]}" --transport json
python3 -IB size_server.py "${args[@]}" --transport mcp
```

The last command starts the stdio MCP launcher. Replay uses
`mcp==1.29.0`.

## Try two proposals

1. Start with `hia_select_smaller` and `{}`. Send the runnable
   `result.size` request. It contains the complete source, source
   identity, explicit goal and two one-site proposals.
2. Inspect `trials`. Exchanging the arguments of `masked` makes the
   872-byte object grow to 880 bytes. Exchanging those of `result`
   produces an 864-byte object. Each measurement includes headers,
   wrappers and padding.
3. Inspect `selected`, `saved_bytes` and `source`. Use the selected
   trial's `sites`, original source and digest, and the selected
   source and digest as `candidate` and `candidate_sha256` in
   `hia_check_swaps`. The [example client](size_example.py) compares
   this independent result with the trial's proof.
4. For your own source use `hia_bindings` and `hia_def_use` to locate
   results. Keep the exact original `source` and `source_sha256`.
   Fill `groups` with your proposals or omit it to try the supplied
   example policy. The policy tests a sample of supported operations
   and a group with a recent result on the right. The response reports
   whether proposals came from the agent or example policy.

Each measured choice requires three calls to pinned ordinary FRAMES.
The v1, v2 and canonical Core outputs must agree. The two-proposal
example requires nine compiler calls, four native swap operations
and three native product measurements. See `cost` for byte counts.
This request accepts only the direct scalar object and direct plain
product routes supported by the earlier comparison tools. There is
no special route selection. The service never loads generated code or
edits a file. A shorter product gives no assurance about runtime speed
or backend correctness.

```bash
python3 -IB size_trial.py "${args[@]}" | cmp - size-result.json
```

The [receipt](size-result.json) covers 64 calls across two fresh JSON
Lines and two fresh MCP sessions. Clients check discovery, both proposal
sources, agreement with the standalone CLI, separate winner verification,
a larger result, a tie, an unexported product and eight refusals per
session. The transcripts match across transports.
