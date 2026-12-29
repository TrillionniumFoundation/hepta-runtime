# Discover size proposals with native HIA

[recent_server.py](recent_server.py) adds `hia_recent_swaps`. The
native reader discovers potential exchanges from the original assembly.
The server checks all proposed positions with Core. The agent decides
which sites to measure.

## Start

Use [the batch setup](BATCH_SIZE.md) with `AUTHOR` pointing to the
matching Hepta experiment containing `recent.py`, `recent.sh`,
`recent.hia.inc` and `recent-example.json`. Keep the frozen 586d7e1
Python package. Set `RECENT` to a new private directory.

```bash
set -euo pipefail
bash "$AUTHOR/recent.sh" "$F" "$RECENT"
args+=(--recent "$RECENT/recent")
python3 -IB recent_example.py "${args[@]}" --transport json
python3 -IB recent_example.py "${args[@]}" --transport mcp
printf '%s\n' '{"tool":"hia_recent_swaps","arguments":{}}' |
    python3 -IB recent_server.py "${args[@]}" --transport json
python3 -IB recent_server.py "${args[@]}" --transport mcp
```

The last command starts the stdio MCP launcher. Replay uses
`mcp==1.29.0`.

## Discover, select and measure

1. Start with `hia_recent_swaps` and `{}`. Follow `result.recent`
   for a seven-item first page. For another module use its exact
   `source` and `source_sha256`. Set an optional `limit` between 1
   and 1,024. The default is 64.
2. Review `sites` and the corresponding `positions`. Each page
   includes the total `count` and the current `returned` count.
   A zero count is valid. The native scan finds positions where a
   previous result is the right operand of a commutative operation.
3. To continue, add the unchanged source to `next.arguments` and call
   `next.tool`. Each request checks the complete original module.
   A stale digest is refused.
4. If `measure` is present, review its goal and site list. Keep
   the proposed page, choose a subset or combine up to 1,024
   distinct sites across pages. Add the original source and send
   the arguments to `measure.tool`. This separate operation checks
   the exact source and Core changes, then measures complete FRAMES
   products. The original remains selected on a tie or regression.

[recent_example.py](recent_example.py) collects 7, 7 and 6 sites.
The first 16 shorten the 1,280-byte example object to 1,168 bytes.
All 20 yield 1,136 bytes. Discovery does not request products. Each
measurement takes six assembler calls. No program supplied by the
client is executed or written to disk.

```bash
python3 -IB recent_trial.py "${args[@]}" | cmp - recent-result.json
```

The [receipt](recent-result.json) records 64 calls in two fresh JSON
Lines and two fresh MCP sessions. Each checks all pages against
the standalone CLI, two client-selected measurements, a fresh empty
query on the revised text and seven refusals. The four transcripts
agree.
