# Check exact HIA operand exchanges

[commute_server.py](commute_server.py) adds `hia_check_swaps`. It
accepts an original source and named results. It can produce a
candidate or verify one already proposed by an agent.

Use [the context setup](CONTEXT.md). Set `AUTHOR` to the matching
[Hepta checkout](https://github.com/TrillionniumFoundation/Hepta/tree/8d9b9de10723488dbbbe73bdeb8d4f9cb66b556c/experiments/hia_author_agent) containing `COMMUTE.md`,
`commute.py`, `commute.hepta` and the saved laws before constructing
`args`. Keep the fixed 586d7e1 Python package. Use a fresh private
directory for `COMMUTE`.

```bash
set -euo pipefail
bash "$AUTHOR/commute.sh" "$F" "$COMMUTE"
args+=(--commute "$COMMUTE/commute")
python3 -IB commute_example.py "${args[@]}" --transport json
python3 -IB commute_example.py "${args[@]}" --transport mcp
printf '%s\n' '{"tool":"hia_check_swaps","arguments":{}}' |
    python3 -IB commute_server.py "${args[@]}" --transport json
python3 -IB commute_server.py "${args[@]}" --transport mcp
```

The last command starts MCP on stdio. The replay uses `mcp==1.29.0`.

1. Call `hia_check_swaps` with `{}`. The guide includes `swaps`,
   `swap_context`, `swap_steps` and the nine `swap_opcodes`.
2. For a direct preview, follow `swaps` or supply `source`,
   `source_sha256` and `sites`. Each of 1 to 16 sites has a
   `function`, `block` and `output`.
3. For independent editing, start from `swap_context`. Reverse each
   two-element `changes.args` in the template and add the original
   `source`. Call `hia_edit_fields` with that template.
4. Add the returned text and digest as `candidate` and
   `candidate_sha256` to the original `swaps.arguments`. Call
   `hia_check_swaps`. Verify `result.supplied_candidate_checked` and
   inspect `result.proof.sites`. Every other source byte and every
   other Core field must be unchanged.

The [client](commute_example.py) runs steps 1, 3 and 4. The result
uses a fixed SMT receipt for pure primitive operations on fixed-width
integers and Booleans. It does not certify backend lowering, product
size, timing or arbitrary program behavior. It writes no source and
executes no submitted program.

```bash
python3 -IB commute_trial.py "${args[@]}" | cmp - commute-result.json
```

The [receipt](commute-result.json) records 64 calls in two fresh JSON
Lines and two fresh MCP sessions. All transcript digests agree, with
nine refused requests per session.
