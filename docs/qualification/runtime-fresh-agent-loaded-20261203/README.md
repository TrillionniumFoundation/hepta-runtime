# Fresh Agent current-slot and installed machine-consumer controls

This change is based on Runtime `4ec9617824255bc2b1978ded638c86723c7b478d`
(tree `00a879b99455b87600b076be5307fda652d37d16`), the current-profile route in #329.
These are observer and protocol controls. They do not claim that a model ran,
that the final unified native installation passed, or that the first milestone
has closed. No production Hepta source/distribution pins change here.

## Required real sequence

The current campaign now requires an actual fresh CLI Agent using all eleven
native MCP tools and a complete emitted-machine `lowering_refinement` result
with method `checked_supplied_machine_bytes`. The exact original response to
successful adoption remains withheld while the original service exits and is
reaped, a distinct service process initializes, and the original adoption key
and body replay to the identical terminal response.

A separate installed consumer then reads the actual current native Store slot,
checks its generation/epoch/context/artifact against that response, independently
proves the selected Core/object/final triple, seals and loads the final image,
binds its own actual executable mapping bytes before and after all 256 registered
native calls, and verifies every result. Only after that boundary does the
Agent receive its unchanged adoption response and issue rollback. The restored
current baseline must pass the same independent proof, mapping and execution
checks before its unchanged rollback response is forwarded.

The existing original-artifact replay and separate post-model cold evaluation
remain additional scenarios. They cannot substitute for the actual current
candidate after restart or current baseline after rollback. The consumer's
mapping belongs to `independent_installed_consumer`; this does not claim an
earlier Worker `hia_evaluate` mapping was proved.

## Controls and retained originals

All runs below used Desktop, `/usr/bin/python3 -I -B -m unittest discover`.
All listed source file hashes were captured before and after each run and
were unchanged. The original reports and stderr are retained byte for byte.

| Run | Durable job | Result | Retained files |
| --- | --- | --- | --- |
| Original reader against new machine/adoption negative cases | `1a23c01c326-e37d-4efa` | 10 failing subcases, expected return 1 | `original-reader.json`, `original-reader.stderr` |
| Strengthened reader, barrier and installed-consumer controls | `1a23bfe599f-e37d-4eb4` | 50 tests passed in 2.455 seconds | `controls.json`, `controls.stderr` |
| Same controls plus public-descriptor synthetic-secret regression | `1a23c085d9d-e37d-4fa9` | 51 tests passed in 3.205 seconds | `controls-privacy.json`, `controls-privacy.stderr` |

The original reader was taken from immutable Git blob
`ca24e1563ee6175b04b370bb8a727fe7dc2f04b8`, SHA-256
`bb3cf4045a381334a5f8e96ffacad473f70e4a9175e9a1a2df2ed3f9af52e911`.
It is the exact same Agent source in this change's base. Its new negative
cases fail because conditional/missing/foreign/unrequested/post-adoption
machine proofs or wrong active artifacts were previously accepted.

The final control command was:

```sh
/usr/bin/python3 -I -B -m unittest discover \
  -s /tmp/runtime-p0-loaded-20261203-v4/tests \
  -p 'test_hia_current_native_*.py' -v
```

The isolated fixture contains the Agent, campaign and installed-consumer test
modules. Two barrier controls use actual distinct subprocesses, initialize
and same-key replay, and verify reaping on failure; their machine consumer is
explicitly mocked. They establish ordering and ownership, not native proof
eligibility. Other controls exercise actual pipes, sealed memfds, exact
source-buffer loading, wheel RECORD/spread/custody, source and package pins,
closed 256-case workload binding, current-slot ordering, actor scope and
negative proof/receipt/mode cases. The duplicate-ZIP warning in stderr is an
intentional refusal fixture.

Public descriptor copies contain only environment variable names at both
levels. The original private descriptor remains local with its complete
SHA-256 and byte count bound in the report. The added privacy control uses
synthetic values only. No actual environment value was read to prove this
property. Descriptor exceptions are fixed messages rather than serialized
descriptor values; process logs record command arguments rather than the
private environment.

## Same-release continuation

Acceptance now records the physical native wheel path, complete depot member
modes and original depot mode, and all installed controller/Worker file modes.
A campaign may use `--acceptance-report` and
`--acceptance-report-sha256` only for a complete original PASS on the same
Runtime/Hepta commit/tree/catalog and persistent SSH target, after rereading
all original compiler/cold/package/wheel/depot/installed bytes and modes.
Its default path still executes acceptance.

The independent checker manifest must use the acceptance's original native
store, compiler, cold report and native wheel. The companion and pinned Z3
wheel are completely checked against installed RECORDs. The consumer runs
with `-I -S -B` in a disconnected bubblewrap namespace that exposes the
installed release and exact inputs, not the source checkout. Native decoder,
CNF, ELF binder and actual Z3 DSO identity must load. Captured verified Python
buffers execute with compiler-option inheritance disabled and producer
imports refused. Native Store observation rolls back without a commit and
requires the complete Store bytes to remain unchanged.

Original model, tool, worker, cold-build, distribution and lifecycle budgets
remain unchanged. The additional 2160-second outer Agent observer allowance
accounts for 180 seconds of checker admission, the original 1800-second model
window and original 180-second post-model cold window. Ordered slot barriers
consume the original model and 180-second tool windows.

Final qualification still needs the real unified source/distribution, its
actual original acceptance, same-release companion, and a real configured
fresh model run. Missing inputs remain HOLD. P1 frozen-model budget eligibility,
other ISA/device targets and Worker-internal live-mapping attestation are
separate work.
