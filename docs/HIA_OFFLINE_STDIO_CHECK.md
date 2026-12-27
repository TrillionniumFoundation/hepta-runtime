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

## Exercise the Rust provider with actual Worker replies

The optional provider probe uses a library test built from this checkout.
It is gated by the default contract and is absent from production builds.
Use the project's locked Rust 1.95.0 toolchain and a trusted local build
directory. Build the library test with the same default HIA catalog as the
server. From the Runtime repository root, run these commands in a fresh
development build environment with the selected Hepta source available.

```sh
out=$(mktemp -d)
cargo test --locked --all-features --lib --no-run --message-format=json > "$out/build.jsonl"
provider=$(python3 -I -B - "$out/build.jsonl" <<'PY'
import json, sys
rows = (json.loads(x) for x in open(sys.argv[1]))
bins = [x["executable"] for x in rows if x["reason"] == "compiler-artifact"
        and x["target"]["kind"] == ["lib"] and x["profile"]["test"]
        and x.get("executable") and x["target"]["name"] == "hepta_runtime"]
if len(bins) != 1:
    raise SystemExit("expected exactly one Runtime library test binary")
print(bins[0])
PY
)
"$provider" --list --exact mcp::hia_provider::offline_provider_tests::offline_provider_frame
python3 -I -B tests/hia_offline_stdio_contract.py \
  --runtime "$RUNTIME_BIN" --runtime-sha256 "$TRUSTED_BINARY_SHA256" \
  --hepta-root "$HEPTA_ROOT" --worker-loop \
  --provider-libtest "$provider" --provider-libtest-sha256 "$TRUSTED_PROVIDER_SHA256"
```

Record both trusted binary digests at build time. The driver checks them
before and after the run. Omit both provider flags for the existing
independent stdio and Worker tests.

A fresh Rust test process decodes the rmcp call, runs production request
preparation and checks the frozen request. The driver independently derives
all launch fields before it uses them to start the local Worker. A second
Rust test process regenerates the parameters, compares them and consumes
the exact Worker stdout and exit code. It validates the report and renders
the MCP response. The driver compares both structured and text results
with the independently checked Worker response.

The short run checks four discovery reports. The 42-call v2 fixture adds
all twelve tools for a total of 46 reports. Each report must reject eight
controls, comprising a nonzero exit code, truncated output, incomplete
status and changes to each of five identities. This gives 368 refusals
for a full run. A stale catalog example stays outside process preparation.
The driver reports the counts under `independent_worker.offline_provider`.

This test invokes the real provider functions and a local Worker. It
leaves the live service dispatch, durable job controller, resource limits,
transport, service installation and deployment unqualified.
