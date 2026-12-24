# Selected local Rust rmcp constant-plan sidecar

This additive source experiment binds the exact Hepta #1454 source-only Worker
and selected three-tool catalog. It does not alter the ordinary Runtime
server, f8db catalog, installed ownership, default producer or release. The
native Rust process is an actual rmcp 3.9.0 server: its `ServerHandler` handles
initialize, list and call, and the narrow bounded stdio `Transport<RoleServer>`
performs strict raw frame admission before the original typed rmcp codec.
There is no intermediary Python MCP server; the selected Rust owner invokes
the original pinned Python HIA Worker directly, uses a separate bounded
jsonschema 4.26.0 validation subprocess for the exact output schema, and returns
the exact Worker structured result. The Worker itself retains original direct
machine-code producer and independent all-input supplied-byte proof.

## Local operator selection

Profile `hepta.hia.experimental.agent.constant-divide-rust-mcp-stdio.v1`
is distinct from the Python #1454 local adapter and ordinary Runtime. Only MCP
2025-11-25, explicit local stdio and the following exact catalog names are
accepted:
- `hia_constant_plan_describe`
- `hia_constant_plan_emit`
- `hia_constant_plan_verify`

An operator supplies the source paths and expected executable/Worker/catalog/
backend hashes. The sidecar validates its actual executable bytes, pinned
Worker and catalog, startup live Worker manifest and typed catalog equality;
every selected call rechecks the Worker/catalog and exact returned identity,
authority and full output schema. The Worker independently requires the
reviewed clean #1433 source tree, pinned solver and separately owned private
0700 scratch. Exact canonical decimal wire strings remain strings and original
canonical plan/proof/object bytes remain inline base64, never fed through
floating-point or linked/executed. The explicit Python interpreter is a trusted
local operator path; the Worker verifies its source and solver identity. This
is a private trusted local operator process, not a multi-tenant sandbox or
network-visible service.

The custom transport rejects duplicate JSON members, noninteger or overflowing
JSON numbers, invalid IDs, wrong protocol selection, unknown methods, extra
call fields, pagination, batches, duplicate IDs, oversized and unterminated
frames. It supports one sequential in-flight request, at most 256 distinct
JS-safe request IDs, 1 MiB newline-inclusive input, and 64 KiB complete
newline-inclusive JSON-RPC output. A too-large input frame is fatal; an
oversized selected output has an explicit bounded protocol error, never
truncated bytes. Child input/output/stderr and elapsed time are bounded, and
owned child process groups are terminated on timeout/cancellation before
reap. No arbitrary child command, tool execution, ordinary owner fallback,
network listener, asynchronous task, durable replay, adoption or slot
operation is exposed.

## Reproduce the qualified build

The measured Runtime dependency source is #623
`cfb4145f1963911e7e6ed305630c3c5b89484132`; exact Cargo.lock SHA-256
`d3cda2ac15280c6c5dc864dee1a2eb8481ccbca790d71c54d7ed698c12e79050`.
The actual isolated Rust 1.95.0 build links the already-built locked dependency
artifacts measured in `rust-receipts.json` (rmcp 3.9.0, serde/serde_json,
tokio, anyhow, sha2, libc). `build_sidecar.sh` verifies their exact content
hashes, then invokes rustc without modifying the original Cargo target. It
is an isolated sidecar build, not the complete Runtime crate or a new
portable Cargo release. Other environments should build the same locked
dependencies and separately qualify their resulting executable.

Obtain the following reviewed public files from Hepta #1454
`427e2c9b92d86b25272e38fc1ae7b28aa7049140`, tree
`fab733a66180498763ab2afc41edfc5b11af849a`, directory
`experiments/hia_x64_constant_plan_agent_selected_20261224`:
`worker.py`, `catalog.json`, `manifest.json`, `fixtures.json`.
Place these exact bytes alongside this experiment in a private disposable
test directory, not in a modified reviewed production checkout. The clean
producer source is the separate #1433 checkout documented by #1454.

```sh
sh build_sidecar.sh /absolute/pinned-rustc /absolute/existing-locked-deps /absolute/test/sidecar
python -I -B test_rust_mcp.py --source-root /absolute/clean-1433 \
 --solver-root /absolute/pinned-z3 --scratch-root /absolute/owned-0700-scratch \
 --output /absolute/new-qualification.json --transcript /absolute/new-transcript.json
python -I -B test_rust_startup.py --source-root /absolute/clean-1433 \
 --solver-root /absolute/pinned-z3 --scratch-root /absolute/owned-0700-scratch \
 --output /absolute/new-startup.json
```

The measured binary hash is recorded in the receipt. The CLI requires:
`--profile`, `--python`, `--worker`, `--catalog`, `--source-root`,
`--solver-root`, `--scratch-root`, `--expected-sidecar-sha256`,
`--expected-worker-sha256`, `--expected-catalog-sha256`, and
`--expected-backend-sha256`. The actual tests construct these exact
operator options; no input tool supplies file paths.

The actual SDK client and independent raw Node relay perform fifteen known
explicit x64 plan emits and fifteen independent supplied-byte verifies each,
check exact original object/canonical plan/proof bytes, reject numeric
u64 wire fields and semantic source mismatches, and retain the full bounded
raw JSON-RPC transcript privately. The unchanged #1454 Rust codec observer
also independently decodes the actual native Rust server's successful
response envelopes. An exact-source separate Rust test crate
(`test_wire_source.py`) proves the response writer at 64 KiB and +1 refusal
and strict numeric/duplicate rules. The full qualification report additionally
records the actual 1 MiB accepted frame, 256 request ceiling, malformed/oversize
refusals and exact counterexample from a valid shaped wrong-Core supplied
object. All scratch result directories were empty at terminal.

No persistent artifact store, keyed durable replay, installed owner/auth/
audit/receipt ledger, cross-platform transport production acceptance, or full
HIA self-hosting is claimed. This is the dedicated local native Rust MCP
boundary that precedes these integration requirements.
