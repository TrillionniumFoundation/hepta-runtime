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

## Admission, equivalence and costs

Use the same interpreter and isolated directories as above. Run each script from
the Runtime checkout with a new private trial directory.

```bash
"$PYTHON" -IB tests/check_hia_native_sdk_gates.py "$ROOT" "$COLD/service/direct" "$COLD/control/native/flat"
"$PYTHON" -IB tests/check_hia_native_sdk_cost.py "$ROOT" "$COLD/service/direct" "$COLD/control/native/flat"
"$PYTHON" -IB tests/check_hia_native_direct_u8.py "$ROOT" "$COLD/service/bootstrap/private/g3/elf"
```

The [113-call private trial](hia_native_sdk_gates.json) compares an incorrect
rewrite and a smaller correct implementation under three conditions.
The incorrect variant passed Core admission and encoding checks. On input 0
it returned 8 where the original returned 7. The equivalence check refuted
the claim. The correct variant matched all 256 inputs. Its artifact shrank
from 17,816 to 13,720 bytes. The size-only context allowed an isolated update
and rollback. A higher minimum reduction rejected the same candidate.
Requiring net benefit also rejected it because costs were incomplete.

The [two further trials](hia_native_sdk_cost.json) account for 52 and 50
calls. A deterministic fixture made zero model calls. Expected usage of
256 calls is a scenario assumption. Several time intervals overlap.
Reporting discovery and model costs still resulted in E_HIA_COST_INCOMPLETE.
No strict cost-based adoption occurred. A 23.0% reduction in file size
gives no timing or net-benefit guarantee.

The [direct assembler](hia_native_direct_u8.json) built each variant twice.
The direct objects are a separate format and deliverable from the SDK
artifacts. The GNU linker was used to load the checked objects in the test.
The correct rewrite matched on all 256 u8 inputs. The wrong rewrite disagreed
on all 256, although both smaller files had 808 bytes and both text sections
had 146 bytes. No service selection changed.

## Independent checks and cost accounting

* [Check exact direct objects and final linked bytes](HIA_NATIVE_DIRECT_U8_PROOF.md) against a small common Core specification.
* [Recompute the timing decision](HIA_NATIVE_SDK_DECISION.md) from the retained measurements.
* [Rebuild the decision program in HIA](HIA_CONTEXT_DECISION.md) and compare its answers with the independent arithmetic implementation.
* [Exercise private consumers](HIA_NATIVE_SDK_CONSUMERS.md) through adoption, rollback and clean reopens.

The strict public decision remains keep_baseline. The isolated timings and hypothetical use counts confer no deployment authority.
