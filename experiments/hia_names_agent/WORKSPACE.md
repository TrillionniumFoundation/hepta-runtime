# Find values across HIA documents

[workspace_server.py](workspace_server.py) adds `hia_find_values` to the
[three-tool authoring session](USAGE.md). A request contains the source
strings of independent HIA modules. The service compares all indexed
positions with admitted Core and checks the multi-source result against
the original byte ranges. A match can go straight to `hia_def_use` and
`hia_rename` for that one document.

## Run the example

Use the Python 3.12 dependencies, Linux x86-64 FRAMES compiler and
[586d7e1 Hepta package](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757)
described in [USAGE.md](USAGE.md). Set `AUTHOR` to the
[author experiment with the value index](https://github.com/TrillionniumFoundation/Hepta/tree/777e41f92cb1f2ba3c8a612b0c2585b31e084bca/experiments/hia_author_agent).
Keep the existing `EDIT`, `LIST` and `OUT` builds. Choose two new private
directories `IDX` and `MANY`. Run in this directory.

```bash
set -euo pipefail
bash "$AUTHOR/value_index.sh" "$ROOT" "$F" "$IDX"
bash "$AUTHOR/defuse_many.sh" "$F" "$OUT" "$IDX" "$MANY"
args=(--hepta "$ROOT" --author "$AUTHOR" --editor "$EDIT/editor"
      --bindings "$LIST/bindings" --defuse "$OUT/defuse"
      --index "$IDX/value_index" --many "$MANY/defuse_many")
python3 -IB workspace_example.py "${args[@]}" --transport json
python3 -IB workspace_example.py "${args[@]}" --transport mcp
```

[workspace_example.py](workspace_example.py) starts with an empty request,
obtains a sample query and chooses the second match. Both spellings of
the example have a `blend.x` binding. Its short v2 spelling has two
visible occurrences, and canonical v1 has three including the entry
declaration. The preview renames only the v1 binding to `left`.

## Connect an agent

Launch the server with the same settings. The second command starts an
MCP stdio process for use by a client.

```bash
printf '%s\n' '{"tool":"hia_find_values","arguments":{}}' |
    python3 -IB workspace_server.py "${args[@]}" --transport json
python3 -IB workspace_server.py "${args[@]}" --transport mcp
```

1. Call `hia_find_values` with `{}`. Use `result.search.tool` and
   `result.search.arguments` for a complete first request. To inspect an
   unfamiliar document, use `hia_bindings` with its `source` to discover
   names and types.
2. Supply an ordered `documents` array of objects with `id` and `source`,
   plus one `function` and `name`. IDs are unique labels. The server
   never opens them as paths. A match identifies a binding within a
   document. The same spelling in another module has its own match.
3. Check `ok`. A successful search has status `def_use` and
   `result.scope` equal to `documents`. `indexed` counts all physical
   positions across the request. `matches` holds matching definitions
   and their selections. `items` pages through the physical occurrences
   in document and byte order. Byte ranges refer to the original source
   named by `document` and `id`. `definition` is the byte start of the
   primary declaration in that source. A search with no matches returns
   empty arrays.
4. Pass the same ordered `documents` and all fields of `next` for each
   following page. The page size is 1 through 64. The query digest covers
   document order, labels, contents, requested names and tool identities.
   Reordering modules or changing a comment requires a fresh query.
5. Use `documents[match.document].source` with `match.selection` for
   `hia_def_use`. Add `new` to preview a rename with `hia_rename`.
   The three results should agree on `def_use_sha256`. Selections are
   content-based. Identical documents can have the same selection, so
   keep their IDs and ordinals when reviewing a preview. No source is
   written or executed.

The native packet includes the command, frame lengths, separators and
exact UTF-8 bytes. It is limited to 1 MiB, 16,384 lines and 256 documents.
All documents together may have up to 61,438 physical value positions.
The readable query holds up to 7,679 matches per document and uses
a separate 1 MiB output buffer. Original per-module syntax and listing
limits still apply. The server checks both complete tables before paging.
Split a large batch into smaller groups. These checks cover each module
independently and provide no cross-module linker or execution semantics.

## Replay

```bash
python3 -IB workspace_trial.py "${args[@]}" | cmp - workspace-result.json
```

The [trial](workspace-result.json) checks two independent JSON Lines and
two MCP sessions with 43 requests each. All four transcripts agree.
Each session begins with an empty guide request, checks five selections
through the single-document tools, and pages through 282 occurrences in
two identical texts. It also checks all 19,196 positions of the generated
indexer's HIA source. Eight expected refusals per session cover duplicate
labels, an invalid module, changed query inputs and invalid pagination.
The test uses a scripted client and launches no network service.
