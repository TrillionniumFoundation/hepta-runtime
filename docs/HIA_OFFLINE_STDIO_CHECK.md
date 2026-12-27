# Offline HIA stdio and Worker checks

Use a trusted local Runtime binary and the clean Hepta checkout identified by
`config/hia-source-pair.json`. The test requires Python 3.11+, jsonschema,
Git and the Worker dependencies. The optional loop runs ordinary Linux
x86-64 native fixtures with GNU ld. Start from the Runtime root, with
`RUNTIME_BIN`, `TRUSTED_BINARY_SHA256` and `HEPTA_ROOT` set for your build.

```sh
python3 -I -B tests/hia_offline_stdio_contract.py \
  --runtime "$RUNTIME_BIN" --runtime-sha256 "$TRUSTED_BINARY_SHA256" \
  --hepta-root "$HEPTA_ROOT" --worker-loop
```

Omit `--worker-loop` for a shorter schema and discovery check. A passing
run prints a JSON summary to standard output. No artifact is installed.

The live Rust endpoint has a private HOME, a test configuration
with only a loopback target, no private SSH configuration, and an empty
executable search path. It receives malformed HIA arguments and stale-catalog
controls only. The test uses the paired Hepta client to paginate tools/list
and compares all HIA input/output schemas, hints, and frozen contract entries.
An independent Worker starts in a new process for each call, with state
private to the test. It validates the live schemas against the actual request
and reply, checks each installation and envelope identity, checks keyed
discovery replay and conflict, and compares a shared stale request digest
between Rust and the Worker. The v2 loop additionally replays a stale variant
of one successful Worker input for each catalog-gated tool through Rust.

The official successful dispatch gate still requires real SSH and a durable
owner. The test records no successful MCP-to-Worker dispatch, remote restart,
native lease, service installation or deployment. See
`docs/HIA_AGENT_NATIVE_MCP.md` and
`tests/hia_native_helper_mcp_integration.py` in Runtime.
