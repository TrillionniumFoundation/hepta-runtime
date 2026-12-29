# Inspect dependencies before proposing a change

[slice_server.py](slice_server.py) adds `hia_backward_slice` to the
[four-tool local workspace](WORKSPACE.md). Use a typed selection from
`hia_bindings` or `hia_find_values`. The native HIA command computes the
backward data closure. The hosted checker derives all dependencies again
from Core and compares every link and mask before returning any page.

## Run an example

Use the existing settings from [WORKSPACE.md](WORKSPACE.md), including
the `hepta/` package at [586d7e1](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757).
Point `AUTHOR` at the [author experiment with the slicer](https://github.com/TrillionniumFoundation/Hepta/tree/5644f7beb659ce59e05490165a30b0c96d527766/experiments/hia_author_agent).
Use a fresh directory `SLICE` and keep the existing trusted builds.
From this directory on Linux x86-64 with Python 3.12, run these commands.

```bash
set -euo pipefail
bash "$AUTHOR/slice.sh" "$F" "$IDX" "$SLICE"
args=(--hepta "$ROOT" --author "$AUTHOR" --editor "$EDIT/editor"
      --bindings "$LIST/bindings" --defuse "$OUT/defuse"
      --index "$IDX/value_index" --many "$MANY/defuse_many"
      --slice "$SLICE/slice")
python3 -IB slice_example.py "${args[@]}" --transport json
python3 -IB slice_example.py "${args[@]}" --transport mcp
```

[slice_example.py](slice_example.py) starts with an empty request and
obtains the complete example from the guide. It follows the first output
of one call and the second output of another call to the same function.
The report identifies `a` and `d` as root data inputs. Both calls still
appear in the review list. The example makes no edit.

## Connect an agent

```bash
printf '%s\n' '{"tool":"hia_backward_slice","arguments":{}}' |
  python3 -IB slice_server.py "${args[@]}" --transport json
python3 -IB slice_server.py "${args[@]}" --transport mcp
```

For MCP use the final command as a stdio launcher with the expanded
arguments. The official SDK version for this experiment is `1.29.0`.

1. Call `hia_backward_slice` with `{}`. Reuse `result.slice.tool` and
   `result.slice.arguments` for the first query.
2. To inspect your own source, obtain one item's `selection` from
   `hia_bindings` or one document's `selection` from `hia_find_values`.
   Add the exact `source` string to those four selection fields.
3. Successful analysis has status `def_use` and `result.scope` equal to
   `backward_slice`. Check `ok`. Inspect `root_inputs` and `totals`.
4. Pass the original arguments with a `view` from the table below.
   For another page, combine the same source with all fields of `next`.
   Each page has up to 64 items. An offset requires `shape_sha256`.
5. Read the conditions, effects and other observations before proposing
   any change. A new source snapshot requires a new selection.

| View | Data |
| --- | --- |
| `definitions` | Demanded values with type, source position and active contexts |
| `operations` | Instructions, sibling outputs and other operand slots |
| `edges` | Consumer and dependency paths with the exact operand witness and call formal where applicable |
| `masks` | Nonzero demand masks in 16 hexadecimal digits, preserving all 64 bits in JSON clients |
| `other_observations` | Uses outside the data closure in a given context |
| `branch_conditions` | Potential control decisions across the reachable call graph |
| `effect_or_resource_barriers` | Calls, effectful instructions, loan and owner operations, explicit traps |

Edge context `-1` denotes the selected root. Other context integers
denote return slots within the containing function. All incoming CFG
edges are possible. The data result is minimal under the structural
rules. A predicate or memory write can still change a result without
being part of that data set. The service never authorizes deletion or
reordering, writes no source, and executes no submitted program.

The native command accepts one admitted module within 1 MiB and 16,384
lines including its query. It supports 61,438 retained positions, 63
return slots and at most 65,536 sweeps. The original listing and reply
limits also apply. Pagination follows complete analysis. A refusal
provides no partial slice.

## Replay

```bash
python3 -IB slice_trial.py "${args[@]}" | cmp - slice-result.json
```

The [receipt](slice-result.json) records 128 requests in two independent
JSON Lines processes and two MCP sessions. Each process receives 32
requests. The driver reconstructs the complete example certificate from
the paged masks and derivation edges. Its digest matches the
[CLI example](https://github.com/TrillionniumFoundation/Hepta/blob/5644f7beb659ce59e05490165a30b0c96d527766/experiments/hia_author_agent/slice-example.json).
The driver also checks a fresh selection after a rename preview, branch
conditions, off-path writes and traps, and six expected refusals per
session. The clients are scripted.
