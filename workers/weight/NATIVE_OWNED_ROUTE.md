# Native owned HIA sessions through the existing weight owner

This increment connects an explicitly configured `hia_owned_v1` session to the
existing Rust MCP coordinator, durable process owner and pinned Unix-socket
client. The native session uses the published Hepta owned-lease ledger. It does
not import Torch, emulate a tensor provider, register a production model, or
replace the existing artifact owner.

## Existing capabilities and the new connection

The repository already contains native model inspection and immutable snapshots
in `src/mcp/rea_model*.rs`. It also already contains exact tensor-element edits,
immutable artifact patch/restore and cohort publication in `weight_tensor.rs`,
`weight_artifact.rs` and `weight_artifact_cohort.rs`; bounded linear forward,
semantic replay, ridge proposals and guarded acceptance have separate modules.
Those capabilities predate this connection. Their model-quality scope and their
own qualification receipts remain independent.

The new code connects the published `NativeOwnedSession` lifecycle to ordinary
`weight_open`/`weight_call`, and adds a restricted `weight_cleanup` route after
the existing close fence. Existing Torch profiles remain compatible. The
optional `native_client` setting still chooses a socket transport only;
`native_provider` grants the distinct native compute authority.

The new cleanup route follows both existing discovery filters: ordinary mode
without Runtime does not advertise it, and Runtime with an empty worker-profile
map does not advertise any worker lifecycle tool. This does not hide the
independent native artifact tools that already belong to the Runtime catalog.

The compiled HIA F32 patch/inverse primitive is a separate implementation path
from Rust file-artifact edits. A successful u8 lifecycle qualification below
does not establish a real F32 buffer transfer, a 9,988-byte adapter edit, a full
159-coordinate provider, or a model-quality improvement.

## Administrator authority

An optional `native_provider` object in an existing `WeightWorkerProfile` has
the following fields:

| Field | Binding |
| --- | --- |
| `manifest_path`, `manifest_sha256` | One pre-existing, ordinary manifest file and its complete byte identity |
| `hepta_source_root`, `hepta_source_sha256` | An administrator-selected Hepta package and its bounded source identity |
| `service_state_roots` | One to three exact, pre-existing service stores |

Native profiles also require the existing complete worker package pin and
`hia_owned_v1` in `allowed_providers`. The manifest uses schema
`hepta.weight.native-authority-manifest.v1`, provider `hia_owned_v1`, and the
published native lifecycle profile as its `profile` object. That profile binds
service implementation identities, slot generations, artifacts, roles and
allowed functions. The qualification scripts create synthetic manifests in
fresh private task directories; they never install an administrator profile.

Rust validates native read/write roots against the configured host policy and
includes this authority in the original profile/session identity. The worker
rechecks canonical ordinary paths, file permissions, manifest bytes, package
source identity, existing databases, implementation identities and the exact
service-root set. It refuses ambient HIA implementation overrides. Missing
service state is not manufactured during admission or cleanup.

The caller may supply the provider, optional expected profile digest and bounded
resource requests. Model shapes, native sources, manifests, service roots,
owners and role plans cannot be granted through `params`. Native authority is
injected into the original resident worker's command line, not the socket
client. A profile with no native setting retains its historical serialization.

The native factory implements its own typed open/inspect/probe/close contract.
It does not pass native objects through Torch tensor methods. `probe` receives
the original transport request ID and invokes only a profile-authorized
role/function; changed content under that identity is rejected.

## Close and reconciliation

The original `weight_close` request and its first native ACK remain immutable.
A false ACK or an unobserved completion is never relabeled as successful
cleanup. The separate route accepts only:

```json
{"session_id":"ORIGINAL_SESSION","request_id":"NEW_OBSERVATION_ID","op":"cleanup_status"}
```

or an explicitly bounded continuation:

```json
{"session_id":"ORIGINAL_SESSION","request_id":"NEW_CONTINUATION_ID","op":"resume_original_close","attempt":1}
```

Attempts are restricted to 1 and 2. Status takes no attempt. There is no generic
`params` object, caller-selected path, function, owner or operation. Rust loads
the original close fence, request, client binding, worker binding and retained
native manifest identity; the Python adapter additionally checks the original
transport pending record and native close intent. All new route admissions
retain the ordinary global effect-owner fence. The route has no retained-effect
exemption and does not un-fence ordinary `weight_call` operations.

`cleanup_status` only observes the existing owned ledger. A completed
observation is immutable under its request ID; use a new bounded observation ID
to observe later state. `resume_original_close` may finish the original finite
cleanup attempt. Neither operation replays an unknown native invocation,
acquires replacement roles, rewrites the original false ACK, or starts a new
model worker. There are at most 16 recovery request identities per session.

The receipt reports `cleanup_confirmed` and `worker_termination_confirmed`
separately. Cleanup requires the bound native observation. Worker termination
requires the original process owner's independently published terminal state.
Only an explicit successful continuation can request a still-identified
worker's termination after cleanup, with a durable single cancellation intent.
A cancellation acknowledgement is not terminal evidence.

If the original worker is unavailable and no previously admitted observation
exists, the route admits no new recovery effect and reports cleanup as
unconfirmed. If the outer close request exists but the inner native close intent
was never committed, it also refuses to manufacture that missing identity.
The standalone native lifecycle's persisted recovery records are retained; this
increment does not provide a new dead-worker cleanup executor. Current-policy
or profile changes cannot grant additional recovery authority.

Local Python handle cleanup attempts every service even if one fails, preserves
the primary protocol/close exception, and retains failed handle identities.
Local detach is never treated as an owned-lease cleanup receipt.

## Executed qualification

The following gates ran on an authorized Linux development host using Rust
1.95.0, the unchanged `Cargo.lock`, a private build target, system Python
and fixed Hepta source. A task-private registry snapshot and an official
`cargo fetch --locked --target x86_64-unknown-linux-gnu` prepared the final build
after unrelated shared-cache contention. No training, live model edit, trade,
or production selection was performed by these gates.

| Gate | Actual result | Scope |
| --- | --- | --- |
| `mcp::weight::` | 37 passed | Existing 28 close/session cases plus 9 native-route cases |
| Exact native-client binding test | 1 passed | Fixed recovery frames and forbidden extra fields |
| Exact global owner-fence classification | 1 passed | 55 ordinary guarded mutations; no new retained exemption |
| Exact legacy and empty-profile discovery | 2 passed | No Runtime-only route in ordinary mode; all seven worker tools absent without profiles |
| Runtime and jobctl build | Exit 0 | Locked/offline binaries from the pinned compilation closure |
| Python cleanup-error tests | 8 passed | Primary-error priority, all handles attempted, broken stderr and false ACK |
| Real Python AF_UNIX/native route | 3 passed | Normal, first-release failure and lost transport-completion cases |
| Real Rust MCP route | 3 passed | Actual stdio MCP, original SSH process owner, pinned Rust client, typed session and official owned HIA |

The final MCP run took 46.772817022 seconds (47.293730571 seconds including its
qualification process wrapper). Each of its three cases created two
private service stores and three official role leases, performed three actual
u8 probes, and repeated their request identities without extra invocations.
Controller restart reused the original worker job. Both failure cases kept the
first false native ACK unchanged, observed the service databases without
release/invocation, and completed an explicitly bound cleanup continuation.
The original transport output and completion record remained byte-identical;
the deliberately missing completion record stayed missing. All six service
stores ended with zero active leases and exactly three owned probe-call records
per case. All three workers had independently confirmed successful terminal
publication and exit code 0.

Each original receipt retains the source identities it actually executed. The
37-case Rust stage precedes the later discovery-list and Python exception
changes. The final Python modules passed the eight exception tests and three
AF_UNIX cases; the final Rust source passed both discovery tests and the
owner-fence check before the rebuilt final MCP run. The final Python route
result is SHA-256
`4820716e24e00e1116ab7579cf3305dad2972b4bee296114feedaecc29884681`;
the final MCP result is
`7df6f342b11f0bb4bc2cdbe9854fe7d98f7806df25a74e1210c42763c45c1ef3`.
The Rust qualification results are
`fb15669bda5cd63fa4fd204254a6b461aea95b67abb35e5b7eef349be9cc8dce`
and `59b3b7102bd91671a311503b7ceb48daf045095586831352499be3fa45745aa0`.
The final locked build/qualification continuation result is
`82bb8e9300bf8366ccf74961d9fc410150377e67887bf00bad710911d52a9c59`.
These are targeted gates, not a complete repository test-suite claim. The
[public qualification receipt](../../docs/weight-runtime/NATIVE_OWNED_ROUTE_QUALIFICATION_20261225.json)
records the actual source and binary identities, per-case outcomes and original
private-archive digest. The archive retains 3,917 original files; it does not
publish private host configurations or service ledgers.

Two earlier MCP harness failures remain archived: an invalid operator-mode
configuration rejected before admission, and a journal-envelope assertion error
after the normal native path had closed correctly. The production source was
not changed to accommodate either. The final fixture uses the host's existing
operator identity and explicitly states that its processes are not an OS path
or network sandbox. No SSH key, sudo permission or installed configuration was
changed. A transient dispatch timeout was reconciled using the identical
idempotency key rather than a duplicate task.

The final discovery tests passed before an external cancellation interrupted the
following build. A first explicit continuation was also externally cancelled
while waiting on the shared registry cache. Both authoritative terminal records
and cancel requests remain archived; neither records a caller or reason, and
neither is described as a code failure. After confirming that neither task
remained active, the final continuation used independent checksum-verified
public registry bytes, preserved `Cargo.lock`, and completed the build and MCP
qualification. Incremental-cache cleanup warnings remain in the original build
log. No shared lock, other task, credential, or user Cargo configuration was
changed. Already passed discovery tests were not repeated by these continuations.

In the false-ACK case the original Rust close observation was a genuine MCP
error envelope, while the original native response remained `closed=false`.
The separate read-only observation and explicit continuation subsequently
confirmed cleanup and worker termination without rewriting either original
record. This preserves the distinction between an error, an unknown result,
and a successful later observation.

## Reproduction

`qualify_native_route.py` uses a pre-provisioned Hepta source root and fresh
private output directory. `qualify_native_route_mcp.py` additionally requires
the newly built Runtime binary, an existing authorized localhost SSH identity,
and a short, pre-existing private parent for test sessions. Both refuse to
overwrite their result directories. Fault workers are explicit qualification
entries with their own package identities; no production module is monkey
patched on disk.

```text
python -B workers/weight/tests/test_native_cleanup_errors.py
python -B workers/weight/qualify_native_route.py --hepta-source HEPTA_SOURCE --output NEW_OUTPUT
python -B workers/weight/qualify_native_route_mcp.py --runtime-binary RUNTIME_BINARY --hepta-source HEPTA_SOURCE --output NEW_OUTPUT --sessions-parent PRIVATE_SHORT_PARENT --authorized-existing-loopback
```

Use the exact Rust commands recorded in the qualification results. The tests
do not infer administrator permission from a model request, and they are not
an instruction to modify an installed host configuration. F32/checkpoint byte
editing and full model quality require separate, explicitly bound evaluations.
