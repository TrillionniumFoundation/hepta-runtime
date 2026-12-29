# Compare direct HIA products

[payload_server.py](payload_server.py) adds `hia_compare_payload` to
the [eight-tool comparison service](ORDER.md). Use it for unexported
modules already accepted by the ordinary direct FRAMES route. Explicit
scalar exports still use `hia_compare_order`. Neither tool loads a
product or runs submitted code.

## Run

Use [ORDER.md](ORDER.md) for the Linux x86-64 setup with Python 3.12
and the [586d7e1 Python package](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757).
Point `AUTHOR` at the [direct-output experiments](https://github.com/TrillionniumFoundation/Hepta/tree/d12f2e95505d9d355d22ac8bc6c24bd25ac7258e/experiments/hia_author_agent).
Keep the pinned FRAMES compiler `F` and choose a fresh `PAY` directory.

```bash
set -euo pipefail
bash "$AUTHOR/order_payload.sh" "$F" "$PAY"
args=(--hepta "$ROOT" --author "$AUTHOR" --editor "$EDIT/editor"
      --bindings "$LIST/bindings" --defuse "$OUT/defuse"
      --index "$IDX/value_index" --many "$MANY/defuse_many"
      --slice "$SLICE/slice" --hoist "$HOIST/hoist" --moves "$MOVES/moves"
      --compiler "$F" --meter "$METER/order_metrics" --payload "$PAY/order_payload")
python3 -IB payload_example.py "${args[@]}" --transport json
python3 -IB payload_example.py "${args[@]}" --transport mcp
```

[payload_example.py](payload_example.py) discovers the request from
the guide and checks both modes. The example moves `pair` before
`one`. The two orders emit different bytes in equally long 866-byte
executables. Each has a 176-byte envelope and 690 bytes of payload.

## Connect an agent

```bash
printf '%s\n' '{"tool":"hia_compare_payload","arguments":{}}' |
    python3 -IB payload_server.py "${args[@]}" --transport json
python3 -IB payload_server.py "${args[@]}" --transport mcp
```

For MCP use the second command as a stdio launcher with expanded
arguments and `mcp==1.29.0`.

1. Call `hia_compare_payload` with `{}`. Send `result.payload.arguments`
   to `result.payload.tool` for the first measurement.
2. For other modules use `hia_move_options` to get a `moving` selection
   and one `before` destination, then supply both with the exact `source`.
3. Keep `inputs` at its default `all` to compare v1, v2 and canonical
   Core JSON. Choose `assembly_pair` explicitly to compare only v1 and
   v2. Both modes require independent hosted Core admission and verify
   the exact requested permutation.
4. Check `ok`, `result.scope == "payload_comparison"`, `format` and
   `candidate_minus_original`. Use `candidate_source` and the fresh
   `updated` selections for further inspection.

The ordinary backend limits each input packet to 1 MiB.
`backend_packet_bytes` indicates that a required representation exceeds
the limit. In `assembly_pair` mode the tool explicitly reports
`backend_core_submitted=false`. It never switches compilers. A missing
ABI, special prefix or adapter cannot be supplied implicitly.

The `sectionless_elf64_exec` profile measures the bytes after the
fixed executable header. The `unframed` profile retains every byte.
Both can include support code and data. The result has no performance
ranking. No object is saved, published or loaded.

## Replay

```bash
python3 -IB payload_trial.py "${args[@]}" | cmp - payload-result.json
```

The [receipt](payload-result.json) covers 76 requests in two JSON
Lines processes and two MCP sessions. All four scripted clients compare
the CLI result, both direct formats and both input modes. They also
check the explicit-export route and stale selections.
