# Diagnose HIA source and preview exact field edits

[local_server.py](local_server.py) adds `hia_diagnose_source` and
`hia_edit_fields` to [the nine-tool launcher](EXTENDED.md). Both
return data over local stdio. They do not overwrite text or run
submitted programs.

## Start

Use the Linux x86-64 setup in [EXTENDED.md](EXTENDED.md).
Set `AUTHOR` to the [local-edit sources](https://github.com/TrillionniumFoundation/Hepta/tree/61781e1cf4aa616a6c31120712833ac5be4016c5/experiments/hia_author_agent)
before constructing `args`. Keep the pinned compiler and Python
package. Choose a fresh private `LOCAL` directory and run from the
runtime experiment directory.

```bash
set -euo pipefail
bash "$AUTHOR/local_edit.sh" "$F" "$LOCAL"
args+=(--local "$LOCAL/local_edit")
python3 -IB local_example.py "${args[@]}" --transport json
python3 -IB local_example.py "${args[@]}" --transport mcp
```

[local_example.py](local_example.py) starts from an empty call. It
asks the server to check an old header on v2 code, previews the
suggested header change, edits three instructions, then separately
checks the resulting Core. It prints the changed tokens and source.

## Connect an agent

```bash
printf '%s\n' '{"tool":"hia_diagnose_source","arguments":{}}' |
    python3 -IB local_server.py "${args[@]}" --transport json
python3 -IB local_server.py "${args[@]}" --transport mcp
```

For MCP use the second command as a stdio launcher with the expanded
arguments and `mcp==1.29.0`.

1. Call `hia_diagnose_source` with `{}`. Read `result.local_steps`.
   The `diagnose` and `edit_fields` entries each contain a runnable
   tool call. To inspect your own text, pass its exact `source`.
2. A diagnostic call can succeed on rejected code. Inspect
   `result.original.accepted` and `result.original.diagnostic`.
   The separate `notes` list reports original UTF-8 byte ranges
   and one-based Unicode columns. For the next page, add the
   unchanged `source` to `result.next`.
3. When `header_preview` appears, add the same `source` to its
   `arguments` and send them to the indicated tool. Only a fully
   admitted change of the v1 marker to v2 can produce this preview.
4. For a valid module, use `hia_bindings` to find a function, block
   and result name. Send `source`, `source_sha256` and `edits` to
   `hia_edit_fields`. Each of 1 to 16 distinct instructions needs
   `function`, `block`, `output` and `changes`. A change can replace
   the whole `op`, `args` or `attrs` field. The
   [batch example](https://github.com/TrillionniumFoundation/Hepta/blob/61781e1cf4aa616a6c31120712833ac5be4016c5/experiments/hia_author_agent/local-example.edits.json)
   edits a literal, arithmetic and a call.
5. Review `result.source` and `result.edits`. The operator checks
   both directions of the byte edits and the host checks the complete
   intended Core. The new behavior still needs review. Retained
   comments can require a separate wording update.

## Replay

```bash
python3 -IB local_trial.py "${args[@]}" | cmp - local-result.json
```

The [receipt](local-result.json) records 84 calls across two fresh
JSON Lines and two fresh MCP sessions. The scripted clients check
the guide, paginated positions, version correction, field edits,
updated def-use and seven refusals per session. Each session returns
the same transcript digest.
