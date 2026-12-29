# Start all 18 HIA author tools

Use [onboard.py](onboard.py) from this directory on trusted Linux x86-64.
The launcher builds 14 named HIA operators and checks the 18-tool server
before recording three local paths. Subsequent launches need one directory.
All sessions use local standard input and output. There is no installation,
network listener or change to a client configuration.

## Build once

The existing Python dependencies, `jsonschema` and a Python environment
supporting `-IB` are required. The MCP replay also uses `mcp==1.29.0`.
Keep `HEPTA_*` overrides unset. Prepare these local inputs.

| Variable | Input |
| --- | --- |
| `ROOT` | [Hepta at 586d7e1](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757) with the 329 `hepta/*.py` files including subdirectories and `examples/hia_bootstrap/assembly_core_frontend.hepta` |
| `AUTHOR` | A separate Hepta checkout's `experiments/hia_author_agent` directory containing the complete author tools through `native_size.sh`, `native_size.py` and their fixtures |
| `F` | A reviewed ordinary second-generation FRAMES executable, SHA-256 `358139bfd33e803577c05c7913ccf1304984b3a7901862955a35ba9caecc29db` |
| `D` | A fresh directory name under an existing private parent on a filesystem allowing execution |

```bash
set -euo pipefail
python3 -IB onboard.py build --hepta "$ROOT" --author "$AUTHOR" \
    --compiler "$F" --tools "$D" | cmp - onboard-result.json
```

The [build receipt](onboard-result.json) covers launcher, frontend,
compiler, package, shell scripts and expected operator digests. Before
recording success, the server checks the actual operators and pinned
author files. The build runs up to four independent Bash commands in
parallel. Add `--jobs 1` for serial setup. If the HIA frontend is in a
separate copy of the same baseline, add `--inputs "$INPUTS"`.

Existing output directories are refused. The build keeps its fixed
self-check inputs and outputs in `D`. A failed build may leave a partial
directory. Inspect it and choose a fresh name before retrying. Keep the
three inputs in place. The local `settings.json` has absolute paths to
`ROOT`, `AUTHOR` and `F`. Do not publish this file or client path settings.

## Open a session

```bash
python3 -IB onboard.py inspect --tools "$D" | cmp - onboard-result.json
python3 -IB onboard.py config --tools "$D"
printf '%s\n' '{"tool":"hia_native_size","arguments":{}}' |
    python3 -IB onboard.py json --tools "$D"
```

Use the `mcpServers.hia` entry printed by `config` in a client that supports
MCP stdio. It supplies an absolute interpreter and argument array. Its
command is equivalent to `python3 -IB onboard.py mcp --tools "$D"`.

Call `hia_native_size` with `{}`. The result contains working calls with
`tool` and `arguments`. Forward these as individual requests. Preserve
the original UTF-8, comments, line endings and supplied digests.

| Goal | First calls in the result |
| --- | --- |
| Learn syntax, inspect references, rename | `walkthrough` in order |
| Locate a binding across multiple sources | `search` |
| Inspect data dependencies and other observations | `slice` and `slice_views` |
| Examine mistakes and edit individual instructions | `diagnose`, `edit_context`, `edit_fields` |
| Request an independent instruction move and measure the product | `options`, `move`, `compare`, `payload` |
| Review swaps and whole-module evidence | `swaps`, `whole` |
| Choose strictly smaller whole products | `size`, `batch`, `native_size_start` and `native_size_steps` |

The integrated launcher explicitly dispatches `hia_backward_slice` to
the slice implementation. This matters because the legacy combined
server stores a local syntax diagnostic under the same `analyze` name as
the inherited slice method. A valid slice query there can return
`analysis_unavailable`. The individual diagnostic and slice implementations
remain unchanged. Use `onboard.py json` or `onboard.py mcp` for mixed sessions.

Run the following integrated replay from four fresh working directories.
The [receipt](onboard-checks.json) covers 132 requests, two JSON Lines
and two MCP launches. Each session sends at least one successful nonempty
request to each of the 18 tools. It alternates backward slices with syntax
diagnostics, inspects all seven slice views, previews a header repair,
rejects two invalid queries, reverses a rename and compares the HIA byte
decision with the independent three-input check.

```bash
python3 -IB onboard_trial.py --tools "$D" | cmp - onboard-checks.json
```

Two optional compatibility commands expand the same local paths for the
earlier [native size example and replay](NATIVE_SIZE.md). They launch
the earlier size server and exercise its size workflow only.

```bash
python3 -IB onboard.py example --tools "$D" --transport json
python3 -IB onboard.py example --tools "$D" --transport mcp
python3 -IB onboard.py verify --tools "$D" | cmp - native-size-result.json
```

The fixed HIA operators and compiler execute locally. Preview tools
never run or load submitted products or write a submitted source file.
Source changes require review. A smaller product says nothing about
runtime speed or backend equivalence. The host still supplies the
protocol, verification and process orchestration.
