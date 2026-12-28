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

## Paired size objectives

Add `--context-decisions` to the provider command above. This opt-in
regression requires both pinned binaries and `--worker-loop`. The client
uses the same Worker request path, schema checks and Rust report checks as
the 42-call fixture. The extra requests use separate campaign keys, target
slots and frozen contexts. Only temporary test state changes.

The [client](../tests/hia_offline_context.py) asks for a block with
`hia_inspect`. It follows the SSA names and computes coefficients modulo
256 for constants and wrapping additions. It accepts a returned expression
only when the input coefficient is one. For this 133-operation fixture,
the client recovers the increment 197 and proposes a compact v2 program.
Both programs must pass admission. The candidate needs separate equivalence
and encoding evidence. Each context requires all four results for each
of the 256 inputs, covering baseline and candidate on both VM and native
code. The client checks each result against the inferred modular addition.

The two thresholds were chosen after seeing a Linux x86-64 size measurement.
They test decisions about the same candidate. The check deliberately fails
if another toolchain places this fixture outside that size interval.

| Minimum reduction | Expected decision | Required final state |
| --- | --- | --- |
| 20% | Adopt, inspect the new slot, then roll back | Baseline active at generation 0, epoch 2 |
| 25% | Retain the original | Slot absent at generation 0, epoch 0 |

The second context must reject both the first context's receipt
(`E_HIA_RECEIPT_BINDING`) and a forced adoption with its own insufficient
evaluation (`E_HIA_EVALUATION_REQUIRED`). The client separately checks the
current slot after the refusals. Baseline and candidate artifact digests must
each agree across contexts.

The [recorded local result](evidence/hia-local-context.json) uses the e34644b
source pair. Both trials observed 17,816 and 13,720 **shared library** bytes,
a drop of 4,096 bytes or 22.99%. This includes ELF layout and alignment.
The trials add 85 reports to the existing 46. Rust accepted 131 matching
reports and rejected 1,048 invalid controls. The stdio executable and the
provider test build have separate recorded digests. This is a deterministic
client regression with local processes. It measures neither LLM proposal
quality nor inference latency. The live transport requirements above remain.


## Source-pair change

The research configuration now selects
[Hepta e34644b](https://github.com/TrillionniumFoundation/Hepta/commit/e34644b877621cb6e549c15f2cfd2f894d1b24ae).
The ordinary Worker installation identity, registry and support contract have
changed. The tool count, catalog and ordinary backend identities are
unchanged. The production flag remains false.

The [three-way source check](evidence/hia-source-pair-matrix.json) uses
stable for 15fd32a, previous for f2d5f3c and local for e34644b. All three
matching source/configuration pairs passed live installation observation.
All six mismatched revisions were rejected. The 20% and 25% decisions
also passed with [the preceding 15fd32a pair](https://github.com/TrillionniumFoundation/hepta-runtime/blob/33e8437546a26f13edf2052d87e8f7924dd01db4/docs/evidence/hia-local-context.json).
Across the two runs the actual native artifacts agreed. The context and
measurement identities changed. A previous receipt cannot substitute
for the current one.

The experiments used a separately pinned debug stdio binary and provider
test binary. These observations cover local development inputs. A release
build, remote dispatch and installation require their own qualification.

## Scalar return checks through the Rust provider

The two opt-in flags below use the same Rust provider frames, independent
Worker process, schema checks and installation checks as the existing
scenarios. Each request has eight refusal controls. Neither scenario uses
an adoption slot. Both require the matching provider test binary.

- `--scalar-returns` loads the pinned v9 workload from the selected Hepta
  checkout. It requires the Worker to prove the direct return of x and
  refute the return of y. It reads the names at the return position and
  checks the SMT query digest. Evaluation must refuse the candidate when
  its behavior receipt is absent, even with admission and encoding receipts.
  After supplying all three receipts the client checks eight inputs on the
  baseline and candidate in both the VM and native execution.
- `--scalar-coverage` checks three cases in each of v8 and v9. A changed
  two-result function beside an unchanged u8 function needs an actual
  distinguishing public input. A SAT result involving an unconstrained
  call return must stay unknown when no real VM difference was established.
  A finite example with a u8 entry and two Boolean arguments on a second
  entry must check all 256 + 4 cases and report both entries.

### Reproduce the research pair

The [test pair](evidence/hia-offline-scalar-pair.json) pins Hepta
`8476a26e6890ff57d5525af0154adc89d94c57b6`. Keep the existing checkout and Runtime defaults intact. Use a
clean separate Hepta checkout for this revision and an empty temporary
directory for the test inputs. The test only needs the Runtime checker,
the deployment contracts and the default catalog in that directory.
The regular check still compares the complete Hepta worktree and index
against its commit, verifies the registry and support contract, then
observes the actual default Worker installation.

Set the binary paths and trusted build digests as above. Export `HEPTA_ROOT`
for the separate checkout, `provider` for the library test and
`TRUSTED_PROVIDER_SHA256` for its digest. The Python interpreter must have
jsonschema and Z3 4.15.4 available under isolated mode. Use Linux x86-64
with GNU ld, libc development files and executable sealed memfd support.

```sh
set -eu
pair=$(mktemp -d)
git archive --format=tar HEAD scripts deploy src/mcp/hia_tool_catalog.json | tar -C "$pair" -xf -
mkdir "$pair/config"
cp docs/evidence/hia-offline-scalar-pair.json "$pair/config/hia-source-pair.json"
python3 -I -B tests/hia_offline_stdio_contract.py \
  --runtime-source "$pair" --hepta-root "$HEPTA_ROOT" \
  --runtime "$RUNTIME_BIN" --runtime-sha256 "$TRUSTED_BINARY_SHA256" \
  --provider-libtest "$provider" --provider-libtest-sha256 "$TRUSTED_PROVIDER_SHA256" \
  --worker-loop --context-decisions --scalar-returns --scalar-coverage
```

The [local report](evidence/hia-offline-scalar.json) distinguishes the
legacy pair, the intermediate Worker at 41176ad and the new pair. The
intermediate Worker passed the direct-return case. The additional coverage
scenario caught a false positive on the mixed interface in v8. The checked
Worker at 8476a26 returned a concrete pair swap in both versions.
The full run covered 223 local provider reports and 1,784 refusals. A
separate run with just the two scalar flags and discovery reproduced both
scenario summaries. The CLI exercised actual stdio discovery and admission.
Launch of valid requests used the local test driver and Rust libtest.
These results give no service activation, remote dispatch, or independent
native semantic proof.

## Agent handoff to the local Pair8 encoder

The optional `--pair8` case uses the [83d2284 source pair](evidence/hia-offline-pair8-pair.json).
Use a clean Hepta checkout at `83d22844fffdc0e9b6ce58c4301088f15716b1e1`.
Keep the default pair and the earlier scalar fixture unchanged. Set the
same trusted binary variables as above. The local replay uses Linux x86-64,
GNU ld 2.44 at `/usr/bin/ld` and Python with jsonschema and Z3 4.15.4.

```sh
set -eu
pair=$(mktemp -d)
git archive --format=tar HEAD scripts deploy src/mcp/hia_tool_catalog.json | tar -C "$pair" -xf -
mkdir "$pair/config"
cp docs/evidence/hia-offline-pair8-pair.json "$pair/config/hia-source-pair.json"
python3 -I -B tests/hia_offline_stdio_contract.py \
  --runtime-source "$pair" --hepta-root "$HEPTA_ROOT" \
  --runtime "$RUNTIME_BIN" --runtime-sha256 "$TRUSTED_BINARY_SHA256" \
  --provider-libtest "$provider" --provider-libtest-sha256 "$TRUSTED_PROVIDER_SHA256" \
  --worker-loop --context-decisions --scalar-returns --scalar-coverage --pair8
```

Keep just `--pair8` on the last line to isolate the handoff. Both runs
require the pinned Rust provider test binary. The [client](../tests/hia_offline_pair8.py)
keeps the operations on the two sides separate.

1. The ordinary Worker imports a v9 unsigned minimum expressed two ways,
   proves admission and behavior equivalence, and supplies both Core
   artifacts via `hia_read`. The client checks the byte digests against
   the issued references and the proof. The Rust provider prepares every
   request and validates the replies. The Worker finishes its part here.
2. The client writes the two exact snapshots into a private directory,
   then runs Hepta's [local reference CLI](https://github.com/TrillionniumFoundation/Hepta/blob/83d22844fffdc0e9b6ce58c4301088f15716b1e1/docs/HIA_PAIR8_CHECKED.md).
   The command `build-pair8 --route standalone-hia` uses a bounded HIA VM
   to encode eight bytes, a hosted ELF writer and GNU ld. The client
   extracts the raw relocatable object and reads the linked file.
3. A fresh `recheck-pair8` process receives the two Core files, raw object
   and final image, with an empty executable search path. No build report
   is supplied. The client verifies both reports against the actual bytes,
   compares the Core obligations with the Worker proof, checks the five
   machine query digests and replays each query in a fresh Z3 solver.

The six local refusal cases remain separate from Rust's invalid-report
controls. Changing only one ELF file breaks text agreement. Changing both
to compute the maximum yields a machine counterexample. A different base
breaks Core equivalence. A different instruction that still computes the
minimum, or an equivalent candidate demanding a different instruction,
fails the exact encoding check.

The Pair8 case never loads, executes, publishes to a Worker slot or adopts
its local image. The other scenarios still use their own standard fixtures.
No new MCP tool, SSH transport, live deployment, general proof of compiler
correctness or performance comparison is implied.

The [recorded run](evidence/hia-offline-pair8.json) used the Rust sources
from `00707b2c7fcffc444011c86c5ce645b4d9ca31b1`. The full command checked
237 Worker reports across 12 tools and rejected 1,896 report controls.
The two scalar cases plus Pair8 reproduced the same three summaries in
110 reports with 880 refusals. Pair8 alone reproduced its summary in
18 reports with 144 refusals, including four discovery reports. All three
runs produced the same `89f039f70f42c7c3` text, object and linked image.
The earlier scalar pair at 8476a26 reproduced both scalar summaries with
the new Rust binaries. Default discovery also passed at e34644b.
