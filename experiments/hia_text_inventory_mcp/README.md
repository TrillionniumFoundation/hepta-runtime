# Assemble once and retrieve all HIA object bytes over stdio

This standalone Rust rmcp endpoint works on Linux x86-64. It accepts
the eight explicit modes of the [Core MCP experiment](../hia_core_mcp/README.md).
It retains only the most recent successful artifact in memory. Its three
tool names are distinct from the earlier experiments. The server does
not read paths from clients, open network connections, deploy programs,
link objects or execute returned code.

## Agent workflow

1. Call `hia_inventory_describe` with `{}` for eight complete examples.
2. Submit one example or an edited source to `hia_inventory_assemble`.
   Set `mode` explicitly. For `exports` and `core-exports`, include the
   distinct names and `max_bytes_per_buffer`. The result contains the
   first page and the full object digest.
3. If `next_offset` is non-null, call `hia_inventory_read` on the **same
   stdio session**. Copy `generation`, `sha256` and `source_sha256`
   from the first page. Set `offset` to the preceding `next_offset`.
   Optional `length` is in bytes and ranges from 1 to 32,768.
4. Check every offset, unchanged metadata, byte count and digest before
   accepting the result. Finish a source before submitting the next one.
   [replay.py](replay.py) shows the full checks using the Hepta MCP client.

For a new edit without a known artifact hash, use [receive.py](receive.py)
with an initialized Hepta `MCPStdio` client. Here `example` is the ELF
request obtained from discovery and `toolchain_sha256` is the reviewed
bundle digest from [observed.json](observed.json).

~~~python
from receive import assemble_bytes

edited = dict(example, source=example["source"].replace("const 51", "const 52"))
data, metadata = assemble_bytes(client.rpc, edited, toolchain_sha256)
~~~

The helper returns immutable bytes and their metadata. Its digest checks
verify transport consistency. A client evaluating a candidate still needs
to check its behavior.

[cache.rs](cache.rs) reads subsequent pages directly from one bounded
byte vector. Reads require the exact generation and both digests.
A repeated identical assembly creates a new generation. A request reaching
the assembly handler discards the old object before parsing arguments.
Wrong hashes, old generations and out-of-range offsets return no bytes.
Generations have only session-local meaning. They confer no authority.

## Local observations

[observed.json](observed.json) covers the
[13127fd baseline](https://github.com/TrillionniumFoundation/Hepta/commit/13127fddfeb53bae9c595f2df8f5b1cc92237fd9).
One MCP process handled the original 441 HIA v1 paths, the additional
61 paths, the separate self-assembly input and the controls in 2,586
JSON-RPC requests. The 502 baseline paths accounted for 502 assemblies
and 2,018 subsequent reads, totaling 73,320,523 artifact bytes. Source
paths and expected hashes stay in the client. The server receives
actual source bytes and explicit options.

| Baseline v1 mode | Assemblies | Pages including first |
|---|---:|---:|
| flat | 342 | 2,029 |
| exec-wide | 75 | 370 |
| exports | 13 | 14 |
| elf | 4 | 4 |
| v6-elf | 4 | 4 |
| bounded-flat | 3 | 36 |
| Total | 441 | 2,457 |

The 441 sources occupy 59,911,718 bytes. Their returned outputs total
73,067,179 bytes. The client checked all lengths and recomputed every
SHA-256. It issued 2,016 read calls after the first pages. The largest
source was 569,966 bytes and its artifact 743,133 bytes.

The other 61 paths returned 253,344 bytes in 63 pages. Five were v2
text, 51 were primitive Core JSON, and five used primitive Core files
from the separate HIA composite lowering run. The endpoint does not lower
composites. Together these are 502 paths with 501 distinct original
source byte strings and 495 distinct artifact hashes. The 143,935-byte legacy Core input returned its
78,568-byte ELF in three pages.

The 499,095-byte `shared.hepta` self-assembly input is outside the 502.
Its 674,002 returned bytes matched the pinned emitter byte for byte over
21 pages. The emitted copy was never run. [controls.py](controls.py)
also exercises a 1 MiB padded v1 source, cache replacement, refusal
after a failed assembly, size and framing limits, invalid arguments and
unknown tools.

## Reproduce

Use the Linux x86-64 build environment from the Core MCP experiment.
Keep both earlier MCP source directories as siblings or pass their absolute
locations via `--base` and `--core`. [stage.py](stage.py) checks the old
inputs and applies [server.patch](server.patch) and
[backend.patch](backend.patch) into a new private work directory.
[derived.sha256](derived.sha256) pins the resulting Rust sources and schemas.
The pinned Runtime build uses Rust 1.95.0 and rmcp 3.9. Python 3.12 with
jsonschema is required for building and replay only.

- Set `RUNTIME`, `DEPS` and `HEPTA` as in the earlier build. Use
  the clean 13127fd baseline for `HEPTA`. Clear `HEPTA_HIA_*` selectors.
- Set `D` to the newer Hepta directory `experiments/hia_x64_additional`
  and `BUILD` to its private installation containing `bin` and
  `shared.hepta`. Both CLI wrappers and their 11 supporting files must
  match the Core MCP pins.
- Set `LEDGER` to the 441-line `native-pairs.jsonl` emitted by that
  experiment's conformance run. Its SHA-256 begins with `271a1cdb`.
  Set `NOMINAL` to the existing `hia_composite_five` output directory.
  Omit both `--products` and `--nominal` for only the original 441,
  self-assembly and controls.

Run from this directory using private, exclusive scratch storage.

~~~sh
set -eu
umask 077
work=$(mktemp -d)
python3 -IB replay.py --runtime-root "$RUNTIME" --deps "$DEPS" \
  --hepta-root "$HEPTA" --bin "$BUILD/bin" --shared "$BUILD/shared.hepta" \
  --ledger "$LEDGER" --products "$D/products.json" --nominal "$NOMINAL" \
  --work "$work/run" > "$work/observed.json"
diff -u observed.json "$work/observed.json"
~~~

The client writes small per-path receipts to `$work/run/receipts.jsonl`
and `$work/run/additional.jsonl`. The report pins their hashes. It releases
the wire history after each response and discards generated objects after
checking them. The standalone MCP command is `$work/run/session/server`
with no arguments. Its actual tool definitions are in `$work/run/src/tools.json`.

## Optional v2 spelling check

[paired.py](paired.py) makes the same mechanical source edits as Hepta's
`hia_v2_corpus`. It verifies each edited source against the v2
SHA-256 recorded in the paired ledger before making a new request. Set `SERVER_SHA256`
to the digest of your reviewed standalone server build. A local build
can include its source directory in the Rust executable. The reproducible
comparison uses the pinned derived sources and tool identities.

~~~sh
python3 -IB paired.py --hepta-root "$HEPTA" --work "$work/run" \
  --ledger "$LEDGER" --server-sha256 "$SERVER_SHA256" > "$work/paired.json"
diff -u paired.json "$work/paired.json"
~~~

In the [second session](paired.json), the 441 v2 spellings totaled
50,475,973 bytes and matched every v1 output length and hash over
2,457 pages. The alternate spellings add no new source paths.

## Limits

- HIA text up to 1 MiB including any HBE1 or HBR1 framing. Primitive Core
  JSON up to 262,144 bytes. Native frontend, normalized-source and backend
  capacities can further restrict acceptance. No automatic fallback.
- At most 1 MiB per artifact, 32 KiB per page and 8 MiB per inbound JSON-RPC
  line. One active request per process. The transport and native stages
  use additional memory beyond the cached bytes.
- The private bin directory, scratch discipline, CPU, file and wait limits
  follow the Core MCP experiment. They do not provide process-tree isolation.
  Use trusted local tools and an exclusive workspace. No production
  registration, formal equivalence, execution safety or speedup is inferred
  from hash agreement or reduced assembly counts.
