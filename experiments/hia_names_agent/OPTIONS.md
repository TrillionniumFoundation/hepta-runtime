# Inspect all available instruction moves

[moves_server.py](moves_server.py) adds `hia_move_options` to the
[six-tool preview service](MOVES.md). It exposes the complete list of
results that can move earlier within one block. Choose a result to page
through its legal destinations. The list follows source order. The
agent decides which orders merit further review.

## Run

Start with [MOVES.md](MOVES.md), including the pinned `hepta/` Python
package at [586d7e1](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757).
Use the [authoring experiment with the native move index](https://github.com/TrillionniumFoundation/Hepta/tree/b17c6ba288075ccf2a33c9e350b7c0a08a35eb4b/experiments/hia_author_agent)
as `AUTHOR`. Keep the trusted builds and choose a new `MOVES` directory.
Run these commands on Linux x86-64 with Python 3.12.

```bash
set -euo pipefail
bash "$AUTHOR/moves.sh" "$F" "$HOIST" "$MOVES"
args=(--hepta "$ROOT" --author "$AUTHOR" --editor "$EDIT/editor"
      --bindings "$LIST/bindings" --defuse "$OUT/defuse"
      --index "$IDX/value_index" --many "$MANY/defuse_many"
      --slice "$SLICE/slice" --hoist "$HOIST/hoist" --moves "$MOVES/moves")
python3 -IB moves_example.py "${args[@]}" --transport json
python3 -IB moves_example.py "${args[@]}" --transport mcp
```

[moves_example.py](moves_example.py) obtains the source from the guide.
It finds one movable result and requests its two destinations on
separate pages. One preview places `independent` before `sum`, the
other before `doubled`. Both retain the comments attached to each
instruction. Neither candidate is saved or executed.

## Connect an agent

```bash
printf '%s\n' '{"tool":"hia_move_options","arguments":{}}' |
    python3 -IB moves_server.py "${args[@]}" --transport json
python3 -IB moves_server.py "${args[@]}" --transport mcp
```

Use the second command as an MCP stdio launcher with the arguments
expanded and the existing SDK pin `mcp==1.29.0`.

1. Call `hia_move_options` with `{}`. Send the returned
   `result.options.arguments` to `result.options.tool`.
2. For your own code, send the exact `source` text instead. Optionally
   include `function` to filter results, or `include_stationary` set
   to `true` to include results with no legal earlier destinations.
3. Check `ok` and `result.scope == "move_options"`. In the `results`
   view each item has a `selection`. Send the same source and one
   selection as `moving`. Function and stationary filters are omitted
   for this second query. A matching selection from `hia_bindings`
   works as well.
4. In the `destinations` view each item has a `before` selection and
   the number of crossed instructions in `distance`. Pass the two
   selections as `moving` and `before`, along with `source`, to
   `hia_move_before` for a checked preview.
5. In either view use all fields from `next` with the same source for
   another page. A page has at most 64 items. A changed source,
   selected result or query filter requires restarting pagination.

`summary` describes the entire input. `total` counts rows in the
current view. For an individual result `prior` is the number of earlier
operations in the contiguous eligible run. `count` is the length of
its legal interval. If a dependency shortens that interval,
`blocked_by` names the input limiting the move. `allowed` is true for
an eligible instruction even if it cannot move earlier. The query
does not rank alternatives or authorize writes.

The packet and reply limits in [MOVES.md](MOVES.md) apply. Each query
checks every native record against independently admitted Core before
returning any page. A later preview uses its own native checks, including
the per-value position limit. No source files or submitted code are run.

## Replay

```bash
python3 -IB moves_trial.py "${args[@]}" | cmp - moves-result.json
```

The [receipt](moves-result.json) covers 108 requests across two fresh
JSON Lines processes and two fresh MCP sessions. Each client discovers
both destinations, compares the paged rows with the CLI report, requests
both previews, checks the updated positions and inspects their data
inputs. The tests also cover unavailable inputs, a stationary result,
stale pages and fresh requests after refusals.
