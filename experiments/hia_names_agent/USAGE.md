# Inspect a value before editing

[usage_server.py](usage_server.py) offers three optional local tools over
JSON Lines or MCP stdio. It keeps the [two-tool launcher](README.md)
available as a separate command. A selection made by the original server
works here with the same pinned dependencies and source.

| Tool | Input | Result |
| --- | --- | --- |
| `hia_bindings` | `{}` or a source module | Ready-to-use calls or typed selections |
| `hia_def_use` | `{}` or source and one selection | The guide or a definition and paged occurrences |
| `hia_rename` | Source, the same selection and `new` | A checked preview and exact edit spans |

## Launch from this directory

Use Linux x86-64 and the Python 3.12 dependencies in [README.md](README.md).
MCP requires `mcp==1.29.0`. Keep `HEPTA_*` variables unset. Use absolute
paths and supply the original `hepta/` package from [586d7e1](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757)
as part of `ROOT`. Use the newer
[author directory](https://github.com/TrillionniumFoundation/Hepta/tree/9e76f70ae42f8ebdf3389a54c0d75bfd718d947e/experiments/hia_author_agent)
for `AUTHOR`. This includes the native query and its independent checker.
Setup uses the pinned FRAMES compiler `F` and fresh private build directories
`EDIT`, `LIST` and `OUT`. Keep all three executables for subsequent sessions.

```bash
set -euo pipefail
bash "$AUTHOR/rename_direct.sh" "$ROOT" "$F" "$EDIT"
bash "$AUTHOR/bindings.sh" "$ROOT" "$F" "$EDIT/editor" "$LIST"
bash "$AUTHOR/defuse.sh" "$ROOT" "$F" "$EDIT/editor" "$LIST/bindings" "$OUT"
args=(--hepta "$ROOT" --author "$AUTHOR" --editor "$EDIT/editor"
      --bindings "$LIST/bindings" --defuse "$OUT/defuse")
python3 -IB usage_example.py "${args[@]}" --transport json
python3 -IB usage_example.py "${args[@]}" --transport mcp
```

[usage_example.py](usage_example.py) has no embedded HIA program or
precomputed selection. It runs a session, obtains the guide and replays
`result.walkthrough`. The example shows `v:u8` defined by `int.sub.wrap`
and used by `ret`. The returned text renames that binding to `difference`.
The original file and the runtime configuration stay untouched.

To run the server directly, use one of these commands. For MCP, configure
the client to launch the Python executable with the expanded arguments.

```bash
printf '%s\n' '{"tool":"hia_bindings","arguments":{}}' |
  python3 -IB usage_server.py "${args[@]}" --transport json
python3 -IB usage_server.py "${args[@]}" --transport mcp
```

## Agent workflow

1. Call `hia_bindings` with `{}`. The three entries in `result.walkthrough`
   each contain a tool name and its complete `arguments`. An MCP client
   can discover this starting point from initialization and `tools/list`.
2. For your own code, call `hia_bindings` with the complete `source` string.
   Choose one item and preserve all four fields of its `selection`.
3. Add the exact `source` to that selection and call `hia_def_use`.
   `definition` is repeated on every page. `items` includes all physical
   occurrences in source order, including the definition. `echo` marks
   a repeated explicit entry declaration. `loan` marks the name in a
   return contract. `uses` counts just the operands. To continue, combine
   the original `source` with the returned `next` until it is null.
4. For each occurrence, `block`, `opcode`, `op` and `item` distinguish
   operations, outputs and operand slots. A non-instruction uses null for
   `op`. Byte ranges are half-open in the original UTF-8 source. Lines and
   Unicode columns start at one. The response includes the exact `spelling`
   and up to 96 Unicode characters on each side within the same line.
   `clipped_left` and `clipped_right` flag shortened context.
5. To preview the edit, add `new` to the source and original selection
   without pagination fields and call `hia_rename`. Verify the returned
   `def_use_sha256` matches the query and review `edits`. Query the revised
   text again to get a fresh selection. Any source change, including a
   comment, invalidates old selections.

Check `ok` before reading results. An MCP refusal also sets `isError`.
The maximum page size is 64. The native query has a 1 MiB packet limit
including its command, 7,680 matched positions and a separate bounded
output table. Pagination applies after the full native check. An
unavailable or inconsistent table prevents the preview. A large custom
request can also exceed the original launcher's limits.

## Reproduce the checks

```bash
python3 -IB usage_trial.py "${args[@]}" | cmp - usage-result.json
```

The [receipt](usage-result.json) records two new JSON processes and two
new MCP processes, each with 48 requests. The 192 replies matched across
the four runs by transcript digest. Each run reuses a selection from the
previous two-tool engine, checks all ten site roles, and covers a
141-occurrence query over three pages, repeated operands, same-name
callees, two results, an escaped returned loan, CRLF and Unicode context.
Each run includes six expected refusals. This is a scripted client trial.

The launcher checks the original package and tool identities plus the
new HIA executable and [Core checker](https://github.com/TrillionniumFoundation/Hepta/blob/9e76f70ae42f8ebdf3389a54c0d75bfd718d947e/experiments/hia_author_agent/defuse.py).
For each selected binding, the complete native table must equal the
hosted Core walk and source map. Every rename also checks that replacing
exactly these spans reproduces the direct editor's bytes. The service
receives text over standard input. It opens no listening port, executes
no submitted program, writes no source file and changes no Worker.
