# Native `HostProcessesParams` projection

This HIA component preserves the original `HostProcessesParams` deserialization
and defaulting used by `host_processes`. The input is the canonical JSON object
from the MCP arguments map. The HIA source handles all parameter decisions;
Python and the standalone Rust executable are authoring/qualification tools.
Configured host lookup, operator permission, SSH, helper execution and result
publication are separate stages.

The original declaration is pinned in `original.json`: required `host: String`,
optional `after_pid: u32`, optional `limit: u16`, and `deny_unknown_fields`.
Omitted or null integers use 0 and 64 respectively; an accepted limit is then
clamped to 1 through 128. Field errors, unknown-field ordering, Unicode,
negative values, integer overflow and floating-point errors retain the exact
locked serde behavior. The upstream Value conversion handles duplicate and
escaped keys before this projection; raw JSON spellings must not be passed as
though they were canonical argument maps.

## Native ABI

The entry is `u32(readbuf input, mutbuf output, mutbuf workspace)` and uses the
compiler's ordinary six-machine-argument borrowed-buffer calling convention.
Words are unsigned 64-bit little endian.

The input has `HPPRQ001`, the exact JSON byte length and kind 1 at offsets
0, 8 and 16; the canonical object bytes begin at 24. No trailing byte belongs
to the frame. Output begins with a 256-byte header:

| Offset | Meaning |
| --- | --- |
| 0 | `HPPRR001` |
| 8 | Status: 0 success, 1 original parameter error, 2 grow workspace, 3 grow output, 4 range refusal |
| 16 | Contract version 1 |
| 24 | Defaulted `after_pid`, on success |
| 32 | Defaulted and clamped limit, on success |
| 56 | UTF-8 host byte length, on success |
| 72 | Exact error text byte length, for status 1 |
| 80 | Required capacity for a growth result |
| 256 | Host bytes or original error text, without a terminator |

All unlisted header words are zero. A normal call returns 256; the body extent
comes from the checked header. The minimum workspace is
`65536 + max(512, input_length)`. Output below 256 bytes returns `0xfffffffe`;
an invalid transport frame returns `0xffffffff`. These transport refusals do
not publish output bytes. Success/error capacity checks first measure the
whole body, so a caller can grow and retry the same pure projection.

## Source authority and build

`author_params.py` derives the source from the exact retained
`native/file_info_params.hepta` and its composition. Every unchanged function
remains exact, and restoring the replaced functions reproduces the entire
original HIA source byte for byte. The original operator, parser, composition,
authoring support, pseudocode and author bytes are captured and rechecked.
Pinned support and compiler modules execute directly from their captured
source bytes, so a timestamp-valid Python bytecode cache cannot replace them.

`build_params.py` uses the existing `CurrentServiceCompiler`, its admitted
cold/source tuple and unchanged native compiler limits. It verifies the actual
compiler source copy, native image, manifest and final input identities.
Both scripts require explicit paths and create fresh output directories.

```sh
python3 -I -S -B authoring/host_processes_controller/author_params.py \
  --runtime "$RUNTIME_SOURCE" --hepta "$HEPTA_SOURCE" --output "$AUTHOR_OUTPUT"

python3 -I -S -B authoring/host_processes_controller/build_params.py \
  --runtime "$COMPILER_RUNTIME_SOURCE" --compiler-adapter "$COMPILER_ADAPTER" \
  --compiler-adapter-sha256 "$COMPILER_ADAPTER_SHA256" \
  --hepta "$HEPTA_SOURCE" --cold-receipt "$COLD_RECEIPT" \
  --source "$AUTHOR_OUTPUT/host_processes_params.hepta" \
  --composition "$AUTHOR_OUTPUT/host_processes_params_composition.json" \
  --output "$BUILD_OUTPUT"

python3 -I -S -B tests/hia_native/host_processes_params/qualify.py \
  --build "$BUILD_OUTPUT" --cases tests/hia_native/host_processes_params/cases.json \
  --output "$QUALIFICATION_OUTPUT"
```

## Actual qualification

ROG compiled the 49-function, 579-block, 5,703-operation HIA source with the
admitted D6056/B3 tuple. Source SHA-256 is
`6b37c0511a7b5e0961cc880c225f2396df922df3aac087f83a329296283c893f`;
native image SHA-256 is
`372dc1a7e73fa837de8bc4df09540e504c9aac4ae644638e86d8e4cc44683713`.
The exact captured-source loading fix reproduced those same source/image bytes.

The independent Rust oracle uses the original struct and pinned
serde 1.0.229 / serde_json 1.0.151 with the original features. Its 134 raw
observations include 110 canonical maps, 15 non-map values and 9 invalid JSON
documents. The actual native projection matched all 110 map observations:
37 accepted values and 73 exact errors. Each matching case also passed exact
output capacity, one-byte-short growth and exact workspace growth; 14
additional transport/capacity controls and input/output/workspace guards passed.
Non-map and invalid JSON observations document the upstream boundary and do
not expand this component's public input contract.

The qualifier binds every stored expectation back to the raw Rust observation
stream, exact input stream, original declaration and oracle execution receipt.
JSONL records are split on byte LF; Unicode line-separator characters remain
ordinary JSON string contents. An initial qualification-driver assertion used
Unicode `splitlines()` and incorrectly split those strings. The failed driver
receipt is retained beside the corrected actual run; no HIA semantic change
was needed. A separately observed remote `launch_unknown` is retained in the
readback record and is not counted as a successful execution.

`qualification/RESULT.json` records `PASS_NATIVE_CANONICAL_MAP_PARAMS`.
Public routing and complete runtime replacement remain explicit integration
work; this component does not grant configuration or execution authority.
