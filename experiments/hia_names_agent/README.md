# Local HIA name discovery and rename previews

An agent can start with an empty request, inspect a complete HIA example,
choose a typed binding, preview a rename and read back the edited source.
The same two tools are available over JSON Lines and MCP stdio. The process
launches two fixed HIA tools and uses the hosted Core verifier. It never
compiles or executes the submitted program. It has no source store, Worker
registration, adoption, installation or file-edit operation.

## Operator setup

Use a trusted Linux x86-64 machine, Python 3.12, the Hepta package dependencies
and `jsonschema`. MCP also needs `mcp==1.29.0`. Keep `HEPTA_*` overrides unset.
Use absolute paths for these launcher settings.

| Setting | Material |
| --- | --- |
| `ROOT` | The [586d7e1 Hepta tree](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757) supplying the 329 Python files under `hepta/` |
| `AUTHOR` | The separate [9b6297e author experiment](https://github.com/TrillionniumFoundation/Hepta/tree/9b6297e068fa6528001974f33961b0826baccd83/experiments/hia_author_agent) with the HIA sources and Python bridge |
| `F` | A reviewed [FRAMES](https://github.com/TrillionniumFoundation/Hepta/tree/9b6297e068fa6528001974f33961b0826baccd83/examples/hia_selfhost_capacity/frames) second-generation compiler. Only the two build commands use it. |
| `EDIT`, `LIST` | Two fresh, private directories for the fixed HIA commands |

Build as documented in [RENAME_DIRECT.md](https://github.com/TrillionniumFoundation/Hepta/blob/9b6297e068fa6528001974f33961b0826baccd83/experiments/hia_author_agent/RENAME_DIRECT.md)
and [BINDINGS.md](https://github.com/TrillionniumFoundation/Hepta/blob/9b6297e068fa6528001974f33961b0826baccd83/experiments/hia_author_agent/BINDINGS.md).
Run these Bash commands from the directory containing this README.

```bash
set -euo pipefail
bash "$AUTHOR/rename_direct.sh" "$ROOT" "$F" "$EDIT"
bash "$AUTHOR/bindings.sh" "$ROOT" "$F" "$EDIT/editor" "$LIST"
args=(--hepta "$ROOT" --author "$AUTHOR" --editor "$EDIT/editor" --bindings "$LIST/bindings")
python3 -IB example.py "${args[@]}"
```

[example.py](example.py) launches a private JSON Lines session. It prints
the checked preview of a subtraction with `v` renamed to `difference`.
The agent gets the original source and the choice from the guide. Nothing
is installed.

## Connect a client

For a single JSON request, keep the Bash array above and run this command.

```bash
printf '%s\n' '{"tool":"hia_bindings","arguments":{}}' |
  python3 -IB server.py "${args[@]}" --transport json
```

For multiple requests send one complete JSON object per LF and read a
reply after each. For an MCP client set the program to the Python executable
and pass the expanded arguments of this command. No listening port is used.

```bash
python3 -IB server.py "${args[@]}" --transport mcp
```

1. Call `hia_bindings` with `{}`. The guide returns two ready-to-use
   `result.examples` and an `example_choice`. The v2 example uses
   `block start(*)`. The v1 spelling repeats the explicit formal names.
2. Pass either example to `hia_bindings`. For another module supply
   `source` as a complete UTF-8 string. Optional `function` filters the
   response. Set `view` to `bindings` for one item per logical SSA name
   or `declarations` for a row per visible spelling. `uses` counts operands.
   `loan_origins` counts references in named return contracts. Ranges are
   zero-based half-open byte offsets. Lines and Unicode columns start at one.
3. The maximum page size is 64. To continue, add the original `source`
   to the fields of `result.next` and call `hia_bindings` again. An
   offset requires the original `source_sha256`. Preserve CRLF and the
   final LF exactly. An empty function can have zero rows.
4. Copy one item's entire `selection` into the next argument object.
   Add `source` and `new` and call `hia_rename`. A selection contains
   `function`, `old`, `source_sha256` and `binding_sha256`. It binds the
   original source, logical definition, Core and direct tool identities.
   A changed comment also requires a fresh selection.
5. Review `result.edits` against the original bytes and inspect the returned
   `source`. To preview the inverse, combine that returned source with
   `result.inverse` and call `hia_rename`. JSON escapes in a loan name
   can return in plain ASCII. Keep original text for exact recovery.

Check `ok` before reading the result. A refusal sets MCP `isError` and
returns a bounded reason. A syntax or Core refusal can include the original
code and location. The guide and the optional
[opcode assistance tools](../hia_author_mcp/README.md) serve different
tasks. No arithmetic mode or resource ownership decision is inferred here.

## What is checked

The launcher compares the relative paths and SHA-256 digests of the
329 package sources at startup. It verifies `bridge.py`, `rename.py` and the
two HIA executables before use. Program arguments never choose paths,
binaries or compiler settings. The qualified interpreter, SDK, dependencies,
trusted local checkout and operator-controlled paths remain prerequisites.
A digest checks identity and grants no authorization.

The server admits the original assembly with source positions. It
reconstructs the visible declaration table from Core and the parser map
and checks every byte against the standalone HIA listing. For a rename,
the native editor receives only the three names and assembly. An
independent role-based source edit must agree exactly. The server admits
the revised program, checks its table, and compares both directions of
the requested substitution in canonical Core. This validates the scoped
alpha-renaming. It makes no general machine-code equivalence claim.

The complete source is limited to 1 MiB. The native command line plus
source, the separate replacement packet, the edited output and each
native declaration table must also fit their individual 1 MiB limits.
The native parser and normal language budgets still apply. The optional
JSON Lines transport accepts 8 MiB per request including LF. An overlong
line ends the stream. The serialized tool payload is bounded to 4 MiB.
The MCP envelope additionally carries the text representation.

## Reproduce the paired transport test

```bash
python3 -IB trial.py "${args[@]}" | cmp - result.json
```

The [recorded trial](result.json) ran two fresh JSON server processes
and two fresh MCP server processes via the official client using
protocol 2025-11-25. Each handled 56 requests. All four produced the
same ordered transcript of request and reply digests. Each session
returned a guide, 20 logical binding pages, four declaration pages,
seven forward and seven inverse previews, and 17 expected refusals.
The client reconstructed every edit and checked canonical readback.
Six of seven inverse previews restored all bytes. The escaped loan
case restored the same Core with a different token spelling. No submitted
program was run. Use `--transport json` or `--transport mcp` with
[trial.py](trial.py) for the corresponding two-session subset.
