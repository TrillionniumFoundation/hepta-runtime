# Larger generated Core on the ordinary comparison service

[extended_server.py](extended_server.py) offers the same nine tools as
[the payload service](PAYLOADS.md). It corrects the earlier description
of the 1 MiB limit. That limit applied to the comparison tool's packets.
The pinned ordinary FRAMES executable itself has an 8 MiB input buffer.

Use the Linux x86-64 setup in [PAYLOADS.md](PAYLOADS.md). Set `AUTHOR`
to the [updated author tools](https://github.com/TrillionniumFoundation/Hepta/tree/5b5caa8b394a0bbabda4e617e59d363c64384a7c/experiments/hia_author_agent)
before constructing `args`. Keep the Python package and sample text
tree at [586d7e1](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757).
The original compiler and every operator image remain unchanged.

```bash
set -euo pipefail
printf '%s\n' '{"tool":"hia_compare_payload","arguments":{}}' |
    python3 -IB extended_server.py "${args[@]}" --transport json
python3 -IB extended_server.py "${args[@]}" --transport mcp
```

With MCP, launch the second command through a stdio client using
`mcp==1.29.0`. Start with `hia_compare_payload` and `{}`, then
follow `result.payload_steps`.

1. Call `hia_move_options` with `source`. Choose one
   `items[i].selection` as `moving`.
2. Call it again with `source` and `moving`. Choose a destination's
   `before` selection.
3. Send `source`, `moving` and `before` to `hia_compare_payload`.
   Keep the default `inputs=all`. The tool submits both assembly
   forms and canonical Core to the same ordinary FRAMES compiler.
   Each order must have three byte-identical outputs.
4. Inspect `original`, `candidate` and `candidate_minus_original`.
   Larger generated packets also report `core_bytes` and
   `backend_core_submitted=true`. Explicit `inputs=assembly_pair`
   still sends just the two assembly forms.

The 8 MiB allowance covers only generated canonical Core. Assembly
commands and each assembly packet still fit in 1 MiB. The compiler
has separate shape limits. No wide compiler is selected and a refusal
never triggers a fallback. See the
[corpus comparisons and controls](https://github.com/TrillionniumFoundation/Hepta/blob/5b5caa8b394a0bbabda4e617e59d363c64384a7c/experiments/hia_author_agent/ORDER_COVERAGE.md).

## Replay

With `INPUTS` pointing to the frozen text tree, run the scripted client.

```bash
python3 -IB extended_trial.py "${args[@]}" \
    --fixture "$INPUTS/experiments/hia_a64_driver/driver.hepta" |
    cmp - extended-result.json
```

The [receipt](extended-result.json) covers 36 calls in two fresh JSON
Lines processes and two fresh MCP sessions. The client starts from the
guide, checks the small example, then discovers the first move in the
larger fixture. It moves `v32` before `v30` in `f0`. The two Core
packets are each 1,257,130 bytes. Both product lengths are 646,084
bytes, with different payload digests. The trial also checks stale
selections and rejects unrecognized input modes and execution requests.
It never loads or runs a submitted program.
