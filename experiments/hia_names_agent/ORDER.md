# Compare the machine code of two HIA instruction orders

[order_server.py](order_server.py) adds `hia_compare_order` to the
[seven-tool authoring service](OPTIONS.md). It accepts the same source
and two selections as `hia_move_before`. The response includes the
checked source preview and exact sizes of the original and candidate
x86-64 Linux objects. The objects stay in memory. No submitted program
is loaded or executed.

## Run

Use the Linux x86-64 setup in [OPTIONS.md](OPTIONS.md), including the
[586d7e1 Python package](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757).
Set `AUTHOR` to the [experiment with the native ELF reader](https://github.com/TrillionniumFoundation/Hepta/tree/bb15ab41e86eeec1bf445856cd61e54b673e8d85/experiments/hia_author_agent).
Use the same pinned FRAMES binary `F` and choose a fresh private
`METER` directory. Run from here with Python 3.12.

```bash
set -euo pipefail
bash "$AUTHOR/order_metrics.sh" "$F" "$METER"
args=(--hepta "$ROOT" --author "$AUTHOR" --editor "$EDIT/editor"
      --bindings "$LIST/bindings" --defuse "$OUT/defuse"
      --index "$IDX/value_index" --many "$MANY/defuse_many"
      --slice "$SLICE/slice" --hoist "$HOIST/hoist" --moves "$MOVES/moves"
      --compiler "$F" --meter "$METER/order_metrics")
python3 -IB order_example.py "${args[@]}" --transport json
python3 -IB order_example.py "${args[@]}" --transport mcp
```

[order_example.py](order_example.py) discovers a source and result
from the server. It pages through the two available destinations and
compares each one against the same original text.

| Position of `independent` | `.text` bytes |
| --- | ---: |
| Original order | 216 |
| Before `sum` | 209 |
| Before `doubled` | 216 |

The smaller code section still gives an 872-byte object, the same size
as the original. These are size measurements. No latency or throughput
was measured.

## Connect an agent

```bash
printf '%s\n' '{"tool":"hia_compare_order","arguments":{}}' |
    python3 -IB order_server.py "${args[@]}" --transport json
python3 -IB order_server.py "${args[@]}" --transport mcp
```

Use the last command as the MCP stdio launcher with expanded arguments
and the existing SDK pin `mcp==1.29.0`.

1. Start with `hia_compare_order` and `{}`. Reuse `result.compare.tool`
   and `result.compare.arguments` for the first comparison.
2. For another module, use `hia_move_options` to find destinations.
   The module must include explicit scalar exports. The server never
   adds an export to make an object.
3. Call `hia_compare_order` with `source`, `moving` and `before` as
   described in [MOVES.md](MOVES.md). Check `ok` and
   `result.scope == "order_comparison"`.
4. Inspect `original`, `candidate` and `candidate_minus_original`.
   `text_bytes` covers the whole code section. `private_prefix_bytes`
   combines all internal bodies. Named public symbols measure wrappers.
   A zero byte delta can accompany a change in `text_sha256`.
5. Review `candidate_source`. For a later query, use that text with
   the fresh selection from `updated`.

For each order the pinned backend emits one object from each of v1,
v2 and admitted Core. The three objects must agree byte for byte for
that order. A native HIA reader and the hosted ELF reader compare the
code section and wrapper ranges. This procedure requires six compiler
calls. All three inputs must fit within the fixed 1 MiB packet budget.
`explicit_exports` means a source preview is possible but this object
profile needs existing public symbols. A backend refusal, spelling
disagreement or failed measurement yields no comparison. The service
does not publish, execute, write or install generated objects.

## Replay

```bash
python3 -IB order_trial.py "${args[@]}" | cmp - order-result.json
```

The [receipt](order-result.json) contains 72 requests across two new
JSON Lines processes and two new MCP sessions. The client checks CLI
agreement, both alternatives, source preview identity, updated
definitions, an omitted-export refusal and stale queries. All four
sessions use scripted discovery and produce the same transcript.
