# Primitive HIA Core JSON and HIA assembly through one local MCP endpoint

This separate Linux x86-64 process reuses the
[original six-mode MCP implementation](../hia_x64_mcp/README.md).
It adds two Core JSON routes and leaves the old server and installation
untouched. The tool names differ so a client can keep both configurations.

1. Call `hia_core_describe` with `{}`. It invokes `hia-x64 --describe` and
   supplies the pinned Core route descriptions, limits and eight complete
   tool requests. The JSON CLI has no discovery command.
2. Pass one example directly to `hia_core_assemble`. Change `source` as a
   UTF-8 string. For a JSON document, pass the original file contents
   as text. The server never receives an input path.
3. Decode `bytes_hex`, check `offset`, then repeat the same arguments
   with `offset` set to `next_offset` until null. Each call fully
   reassembles the input. Check the target, mode, entrypoint, source,
   external export list, buffer bound and toolchain identity across pages.
   Verify the joined length and full SHA-256. A refusal releases no bytes.

| Mode | Input and route |
|---|---|
| `core-elf` | Primitive Core JSON with embedded exports, via `hia-json-core elf` |
| `core-exports` | Primitive Core JSON with no embedded exports, via `hia-json-core exports` |
| `elf`, `exports`, `flat`, `bounded-flat`, `exec-wide`, `v6-elf` | The six text modes through `hia-x64` |

Only the two external-export modes require `exports` and
`max_bytes_per_buffer`. See [core_examples.json](core_examples.json).
A numeric bound alone cannot establish buffer ownership or lifetime.

## Native stages and limits

The JSON wrapper runs HIA `admit4` on the original bytes, HIA `version`,
then HIA `admit4` again on its output. The version stage requires a single
unescaped primitive schema marker. It changes the version digit from 1–7
to 8, preserving 8 and 9. HIA `render` or `render-flat` supplies assembly
to `hia-x64`. Bash orchestrates these pinned stages. Rust rmcp handles
the protocol, limits and output pages. Neither process invokes Python.
A successful pair of admissions establishes acceptance of those two
documents. It supplies no general semantic preservation or machine proof.

- MCP accepts up to 131,072 bytes of HIA text or 262,144 bytes of primitive
  JSON. Both source limits are transport bounds. Native stages may refuse
  smaller inputs. A 131,072-byte padded v1 scan was accepted, while a
  padded v2 byte function at that size hit a native capacity refusal.
- Each artifact is at most 1 MiB. Each response carries at most 4,096 bytes
  of it. JSON-RPC input lines are bounded at 2 MiB. There is one active
  assembly request per session. Text requests have a 45-second wait limit,
  Core requests 120 seconds. Per-process limits are six CPU seconds,
  128 MiB virtual memory, 1 MiB per regular file, 64 descriptors and no
  core dumps. These do not isolate the whole process tree.
- Both wrappers inherit one exclusive private scratch parent. Each creates
  its own temporary subdirectory. Check the parent for emptiness before
  and after the whole request. A timeout may require discarding the session.
  The service accepts no deployment settings, command strings or paths and
  never links, loads or runs returned bytes. No production tool is registered.

## Build and replay

Use Rust 1.95.0, Python 3.12 with jsonschema, Bash, GNU patch, GNU
coreutils and `/usr/bin/prlimit` on Linux x86-64. Clear any `HEPTA_HIA_*`
selectors. Use trusted private inputs and no concurrent writers.

- Set `RUNTIME` to Runtime with the locked Cargo dependencies and
  `DEPS` to the absolute `target/debug/deps` directory from a clean
  `cargo build --locked --bin hepta-runtime` with matching fingerprints.
- Set `HEPTA` to the clean [13127fd baseline](https://github.com/TrillionniumFoundation/Hepta/commit/13127fddfeb53bae9c595f2df8f5b1cc92237fd9)
  for fixtures and client code. The companion Hepta experiment directory
  `D` is `experiments/hia_x64_additional` in the newer checkout.
  Follow its build instructions and set `BIN` to the resulting 13-file
  directory with the wide `admit4` and both CLI manifests.
- Keep the sibling `hia_x64_mcp` experiment or pass its absolute path as
  `--base` to both scripts. [build.py](build.py) checks [base.sha256](base.sha256),
  applies [server.patch](server.patch) and [backend.patch](backend.patch)
  into the new work directory, extends the schemas and verifies
  [derived.sha256](derived.sha256) before compiling. The generated catalog
  and sources remain under `$work/run/src`. [files.sha256](files.sha256)
  pins the two wrappers, two manifests and nine native tools.

Run from this directory.

~~~sh
set -eu
umask 077
work=$(mktemp -d)
python3 -IB replay.py --runtime-root "$RUNTIME" --deps "$DEPS" \
  --hepta-root "$HEPTA" --bin "$BIN" --work "$work/run" > "$work/replay.json"
diff -u observed.json "$work/replay.json"
~~~

The MCP client launches `$work/run/session/server` with no arguments.
[replay.py](replay.py) made 79 JSON-RPC requests with the real Hepta
stdio client. The original six examples matched their previous output
hashes. A fixed scalar function matched across all nine primitive schema
labels. The replay also checked 25 protocol errors and 11 typed refusals.
[observed.json](observed.json) records the 143,935-byte legacy Core
input, its 60,509-byte HIA rendering and the 78,568-byte relocatable
ELF retrieved over 20 pages. The ELF has five exports and imports
`calloc` and `free`. Direct CLI, separate HIA stage invocations and
rejoined MCP bytes agreed.

## Additional corpus replay

Use the same reviewed server build and its recorded `SERVER_SHA256`.
Set `NOMINAL` to the output of Hepta's separate `hia_composite_five`
replay. The five composite source documents need those independently
lowered primitive Core files. This service does not perform that lowering.

~~~sh
python3 -IB corpus.py --hepta-root "$HEPTA" --products "$D/products.json" \
  --nominal "$NOMINAL" --work "$work/run" --server-sha256 "$SERVER_SHA256" \
  > "$work/corpus.json"
diff -u corpus.json "$work/corpus.json"
~~~

[corpus.py](corpus.py) uses freshly returned MCP bytes and compares each
source, payload and output digest with the fixed 61-path ledger, then
reads the ELF function symbols. [corpus.json](corpus.json) covers 51
primitive JSON paths, five HIA v2 paths and five separately lowered
composites. In 100 JSON-RPC requests the client reassembled 97 pages and
matched all 61 object hashes and 93 exports. This counts paths, with 60
distinct original source byte strings. It measures no execution speed or
physical device compatibility.
