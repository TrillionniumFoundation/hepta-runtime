# Native SDK component loops

These Linux x86-64 checks use a new temporary SQLite store and the
project's in-process domain SDK. Six MCP images handle the request
envelope, session, input diagnostics, admission, response validation and
reply framing. A seventh controller image validates responses to
`hia_verify`. Only the fixed fixtures in these tests enter the SDK.
No controller, MCP server or Worker process runs.

Use trusted private outputs of
`experiments/hia_direct_controller/combined.sh` and an unmodified
Hepta checkout at `632c7a928a762b2de842fed56f4d658ad07ff675`.
Set ROOT to the checkout, COLD to the completed private build and TRIAL
to an unused directory outside both repositories. The project Python
environment needs jsonschema. The shared-library path uses GNU ld.
Run from hepta-runtime.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
for entry in check_hia_native_sdk_loop.py check_hia_native_sdk_plan.py
do
    env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
      LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB "tests/$entry" \
      "$ROOT" "$COLD/service/direct" "$COLD/control/native/flat"
done
```

## Recorded Linux x86-64 run

The Python 3.12 trial used ROOT at the version above. DIRECT and
CONTROLLER_FLAT came from a private cold build at
`7d96c9e54585fd892b5c29338acd584831f9af23`. Both commits have identical
Git blobs for `experiments/hia_wide_direct/native.list`,
`experiments/hia_direct_controller/sources.list` and
`experiments/hia_direct_controller/combined.sh`. The domain service
source differs. The test checks the exact service source at ROOT and
each image digest before opening the private SDK store.

| Observation | Result |
| --- | --- |
| [Scalar loop](hia_native_sdk_loop.json) | 45 requests across 12 tools, smaller artifact, stale adoption and incorrect artifact binding refused, rollback confirmed |
| [Agent layout](hia_native_sdk_plan.json) | 21 requests, two different 1,016-byte objects, mismatched receipt rejected with `E_HIA_PLAN_RECEIPT`, outcome unchanged, empty audited event list |

## Scalar loop

The loop wraps `scripted_loop` from
`tools/hia_agent_native_qualification.py`. It carries a baseline and
a caller-supplied simplification in HIA assembly v2. The workload covers
all 256 input values of a single unsigned byte. The program checks Core
admission, equivalence on the selected domain and re-emission of the
native artifact. It reads both ELF files back through `hia_read`, checks
their digests and records their sizes. The synthetic baseline includes
128 redundant additions to cross a linker page boundary. The outcome
measures artifact size. It supplies no C++ or Rust speed comparison.

The state transition tests adopt the candidate, reject an obsolete
version, roll back to the baseline and read the private slot. A final
negative test changes the native artifact digest under the original
build receipt. The temporary store closes after each run.

## Agent layout

The second fixture keeps the same Core and supplies an explicit
`agent_plan` for its basic-block order. The plan must first pass a
scoped verification. The fixture checks two distinct x86-64 relocatable
ELF files, detects a mismatched plan receipt and checks both Boolean
inputs using shared-library delivery. Its CPython audit hook observes
process-creation, connection and LLVM import events only while emitting
and reading the two relocatable objects. Native-library activity beyond
CPython's event stream is outside that observation.

Both loops use the default hosted compiler path and native protocol
components. Neither script claims a fully self-hosted Worker, a whole
machine-code refinement proof or an installed release transition.

## Results

Both fixtures passed with Python 3.12 in isolated development directories.
The [45-call loop](hia_native_sdk_loop.json) exercised all twelve tools
and all 256 u8 inputs. It rejected a stale generation, rejected a
mismatched artifact digest, and returned to the earlier selection.
The two artifacts were 17,816 and 13,720 bytes. The fixture's own
evaluation reported improved. This result does not measure a latency gain.

The [21-call agent-plan trial](hia_native_sdk_plan.json) emitted two
distinct 1,016-byte object files. It rejected a receipt for the other plan.
Its evaluation reported unchanged, despite the changed layout. The
observation window recorded no matching CPython events. Each process
used its own new temporary state and left the live selection untouched.
