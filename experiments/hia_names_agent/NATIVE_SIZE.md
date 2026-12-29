# Choose native HIA exchanges with an explicit byte goal

[native_size_server.py](native_size_server.py) adds `hia_native_size`.
The HIA operator discovers positions, applies a chosen subset, measures
the complete direct products emitted by pinned FRAMES, and returns the
size decision. A host independently checks admission, selection,
source changes, typed Core laws, byte counts and the decision before
returning a preview.

Use [the discovery setup](RECENT.md) with `AUTHOR` pointing to the
matching Hepta experiment containing `native_size.py`,
`native_size.hia.inc`, `native_size.sh` and `native-size-*.json`.
Keep the frozen 586d7e1 Python package. Set `NATIVE` to a new private
directory on Linux x86-64.

```bash
set -euo pipefail
bash "$AUTHOR/native_size.sh" "$F" "$NATIVE"
args+=(--native-size "$NATIVE/native_size")
python3 -IB native_size_example.py "${args[@]}" --transport json
python3 -IB native_size_example.py "${args[@]}" --transport mcp
printf '%s\n' '{"tool":"hia_native_size","arguments":{}}' |
    python3 -IB native_size_server.py "${args[@]}" --transport json
python3 -IB native_size_server.py "${args[@]}" --transport mcp
```

The last command is the stdio MCP launcher. Replay uses `mcp==1.29.0`.

1. Start with `hia_native_size` and `{}`. Follow `result.native_size_start`.
   It calls `hia_recent_swaps`. For another input supply your exact
   source and digest to that discovery tool.
2. Review `sites`, `positions` and `offset`. Each global index is the
   page offset plus its zero-based position on the page.
3. Copy `native_size.arguments` from the discovery result and add the
   original `source`. Preserve the source digest, native table digest
   and `whole_product_bytes` goal. Omit `indexes` for all sites.
   To choose a subset, supply 1 to 1,024 distinct indexes. Use
   `native_size_indexes` from the initial guide for the sample subset.
4. Call `hia_native_size`. Inspect `decision`, `cost`, `selected`, the
   exact `sites` and the returned source. A stale table or original
   source is refused. A discovery with no sites yields an unchanged
   preview. A tie keeps the original.
5. For an independent three-input cross-check send these same sites
   and original source to `hia_measure_swap_batch` with the same goal.
   The [example](native_size_example.py) compares the selected source,
   whole product digest and Core evidence.

The sample starts at 1,280 bytes. Ten alternating sites reduce it to
1,208 bytes. All 20 sites reduce it to 1,136. Each nonempty direct
request incurs one fresh native discovery, two FRAMES calls, four
native proposal/measurement/decision calls and separate verification
windows. The optional three-input comparison adds six FRAMES calls.
The tool never loads the resulting programs or saves a source file.
It does not measure runtime speed.

```bash
python3 -IB native_size_trial.py "${args[@]}" | cmp - native-size-result.json
```

The [receipt](native-size-result.json) covers 68 requests in two
fresh JSON Lines and two fresh MCP sessions. It includes discovery,
partial and complete proposals, comparisons with the standalone CLI
and three-input path, an empty suggestion set, and eight refusals in
each session.
