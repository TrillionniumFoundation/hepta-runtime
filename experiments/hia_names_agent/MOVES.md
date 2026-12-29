# Preview one explicit instruction move

[hoist_server.py](hoist_server.py) adds `hia_move_before` to the
[five-tool inspection service](SLICES.md). The agent chooses the
instruction and the destination in the same source snapshot. The native
HIA helper builds a candidate. The hosted checker independently permutes
the original Core, reassembles the candidate and checks the inverse.
The tool returns the source as text and writes no file.

## Start

Use Linux x86-64, Python 3.12 and the trusted builds in [SLICES.md](SLICES.md).
Keep `ROOT` pinned to the [586d7e1 package](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757).
Use `AUTHOR` from the [experiment with hoist.sh](https://github.com/TrillionniumFoundation/Hepta/tree/620a271083dd4e324676cbda73cb287a92cde103/experiments/hia_author_agent)
and set `HOIST` to a fresh build directory. Run from here.

```bash
set -euo pipefail
bash "$AUTHOR/hoist.sh" "$F" "$SLICE" "$HOIST"
args=(--hepta "$ROOT" --author "$AUTHOR" --editor "$EDIT/editor"
      --bindings "$LIST/bindings" --defuse "$OUT/defuse"
      --index "$IDX/value_index" --many "$MANY/defuse_many"
      --slice "$SLICE/slice" --hoist "$HOIST/hoist")
python3 -IB hoist_example.py "${args[@]}" --transport json
python3 -IB hoist_example.py "${args[@]}" --transport mcp
```

[hoist_example.py](hoist_example.py) discovers the request from the
server. It moves an independent `bit.xor(x,y)` from op 2 to op 0. Two
leading comments, indentation and the inline comment move with it. The
client checks the new definition, then asks `hia_backward_slice` for
the inputs at the new position. The returned inputs are `x` and `y`.

## Connect an agent

```bash
printf '%s\n' '{"tool":"hia_move_before","arguments":{}}' |
  python3 -IB hoist_server.py "${args[@]}" --transport json
python3 -IB hoist_server.py "${args[@]}" --transport mcp
```

Use the second command as an MCP stdio launcher with the arguments
expanded and the existing SDK pin `mcp==1.29.0`.

1. Call `hia_move_before` with `{}`. Copy `result.move.tool` and
   `result.move.arguments` for the first preview.
2. For other inputs, call `hia_bindings` with the complete source.
   Take two items of kind `instruction_result` from one basic block.
   An item from `hia_find_values` for the same text works too.
3. Set `source` to that exact text. Set `moving` to the later item's
   entire `selection` and `before` to the earlier item's `selection`.
4. Inspect `ok` before using a response. A preview has
   `result.scope == "same_block_move"`. Check `result.source` and
   `result.evidence`. The moving group covered `source_span` and now
   occupies `candidate_span` at `insert_at`. All ranges are half-open
   UTF-8 byte offsets. Op indices start at zero.
5. Use `result.source` and either selection from `result.updated` for
   further queries. Selections from the prior text will be stale.

## When a request is refused

| Reason | Review |
| --- | --- |
| `stale_source` or `binding_selection` | Obtain both selections from the exact text again. |
| `different_functions` or `different_blocks` | Choose a single block. |
| `instruction_results` or `move_earlier` | Choose a later result to move before a distinct earlier one. |
| `instruction_barrier` | Check every opcode in the inclusive interval against `result.move_opcodes` from the guide. |
| `layout_barrier` | Keep blank lines as group boundaries. |
| `input_not_available` | Locate all operands with `hia_def_use`. Choose a point after their definitions. |

The service checks both selected definitions and their uses again on
the candidate. Calls, memory operations, resource transitions and
instructions that may trap are excluded from the interval. The guide
lists 18 allowed scalar opcodes. This bounded check gives no speedup
estimate or proof of backend correctness. The service runs no submitted
program, writes no source, and has no apply operation. The native packet
limits are 1 MiB, 16,384 lines, 61,438 positions and 63 return slots.
The listing, per-value def-use and reply size limits also apply.

## Replay

```bash
python3 -IB hoist_trial.py "${args[@]}" | cmp - hoist-result.json
```

The [receipt](hoist-result.json) covers 104 requests across two fresh
JSON Lines processes and two fresh MCP sessions. Every session uses
all six tools and compares the preview with the independent CLI receipt.
It also checks a rename after a move, workspace matches for the old and
new texts, stale selections, dependency and effect barriers, and a
successful replay following the refusals. All clients are scripted.
