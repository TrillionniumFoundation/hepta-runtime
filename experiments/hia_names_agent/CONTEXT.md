# Ask for context before editing HIA

[context_server.py](context_server.py) adds `hia_edit_context` and
allows `hia_edit_fields` to check the exact query digest before
returning a preview. The original editing API remains available.

## Start

Use [the local setup](LOCAL.md) with `AUTHOR` pointing to the
[context experiment](https://github.com/TrillionniumFoundation/Hepta/tree/28391703d911be0f397bbc43758edeaa84280059/experiments/hia_author_agent)
or a matching later checkout. Set it before constructing `args`. Keep
the frozen 586d7e1 Python package and the same native tools. No further
executable is needed.

```bash
set -euo pipefail
python3 -IB context_example.py "${args[@]}" --transport json
python3 -IB context_example.py "${args[@]}" --transport mcp
printf '%s\n' '{"tool":"hia_edit_context","arguments":{}}' |
    python3 -IB context_server.py "${args[@]}" --transport json
python3 -IB context_server.py "${args[@]}" --transport mcp
```

The last command is the stdio launcher for MCP clients using the
expanded arguments. The replay uses `mcp==1.29.0`.

## Use the tool

1. Start with `hia_edit_context` and `{}`. Follow `result.edit_context`
   for a runnable three-instruction query. For your own text supply
   `source`, `source_sha256` and 1 to 16 `sites`. Each site names
   `function`, `output` and a `fields` list drawn from `op`, `args` and
   `attrs`. Use `hia_bindings` to find result names.
2. Review `result.sites` for each original line and verified location.
   Read `result.view` for dependencies and consumers. The bounded
   query can refuse a cycle requiring a whole-module view.
3. Copy `result.template`, add the same `source` and replace the
   current values inside each `changes` object. Retain both digests,
   order, selectors and field sets. Send it to `result.preview_tool`.
4. Check `result.context_checked`, the revised source and the byte
   edits. The source digest covers comments and spelling. The query
   digest binds the selected Core view. A freshly admitted preview
   can still change program behavior.

[context_example.py](context_example.py) performs this exchange in a
fresh subprocess. It prints the inspected lines, view and changed
text. Neither launcher writes source or runs submitted programs.

```bash
python3 -IB context_trial.py "${args[@]}" | cmp - context-result.json
```

The [receipt](context-result.json) covers 72 calls across two fresh
JSON Lines and two fresh MCP sessions. Each client starts with the
guide and checks nine refusals. All four transcript digests agree.
