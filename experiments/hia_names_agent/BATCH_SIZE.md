# Send a single size proposal spanning multiple windows

[batch_server.py](batch_server.py) adds `hia_measure_swap_batch`.
A proposal names up to 1,024 results. All exchanges belong to a single
candidate. Native operators still process at most 16 sites at once.

Use [the size setup](SIZE.md) with `AUTHOR` pointing to the matching
Hepta experiment containing `size_batches.py`, `batch_preview.py` and
`batch-example.*`. Keep the pinned 586d7e1 Python package and the same
native binaries.

```bash
set -euo pipefail
python3 -IB batch_example.py "${args[@]}" --transport json
python3 -IB batch_example.py "${args[@]}" --transport mcp
printf '%s\n' '{"tool":"hia_measure_swap_batch","arguments":{}}' |
    python3 -IB batch_server.py "${args[@]}" --transport json
python3 -IB batch_server.py "${args[@]}" --transport mcp
```

The last command is the stdio launcher for MCP. Replay uses
`mcp==1.29.0`.

1. Start with `hia_measure_swap_batch` and `{}`. Follow `result.batch`.
   The example has 20 dependent operations across two windows.
2. For your own source send `source`, `source_sha256` and
   `goal: "whole_product_bytes"`. Supply one `sites` array of
   `function`, `block` and `output` selections. Omit it to try every
   eligible recent right-hand result within the limit.
3. Review `proof`, `cost`, `verdict` and `selected`. The preview
   returns the selected source. The original stays on a tie or
   regression. The entire measurement requires six compiler calls.
4. To reproduce the proposed text sequentially, use `hia_check_swaps`
   on groups of at most 16 sites. Pass the previous preview and its
   digest as the next input. Compare the last text and Core identities
   with the proposed identities in `proof`. This verification is
   separate from the size decision.

The [example](batch_example.py) performs that cross-check. The full
proposal shortens a 1,280-byte object to 1,136 bytes. The first 16
swaps alone yield 1,168 bytes. No client or server writes the selected
source or runs generated products. Smaller size does not imply faster
execution.

```bash
python3 -IB batch_trial.py "${args[@]}" | cmp - batch-result.json
```

The [receipt](batch-result.json) covers 68 requests across two cold
JSON Lines and two cold MCP sessions. Each session compares the CLI
receipt, reversed site order, separate sequential replay, larger
inverse, first window alone and nine refused requests.
