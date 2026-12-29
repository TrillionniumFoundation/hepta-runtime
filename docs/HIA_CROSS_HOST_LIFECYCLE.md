# Dedicated HIA MCP across two machines

`tests/hia_cross_host_lifecycle.py` qualifies an actual Rust stdio MCP controller
and its dedicated HIA Worker on a different Linux machine. It consumes an
existing operator SSH route. It does not install a service or change SSH
authentication, host keys, or the production runtime configuration.

The gate rejects loopback destinations, equal machine identities, reused state,
dirty selected sources, a changed client catalog, and missing Worker installation
pins. A successful run includes the original Worker terminal publications and
every stdout/stderr byte before and after a normal controller exit and restart.
Replaying the exact original HIA calls must return the same responses and retain
exactly the same Worker owners, terminals and complete logs.

The gate checks the inventory in both directions before controller replay.
Every reported job must belong to the scene, and each distinct request digest
must have exactly one job. Repeated observations of identical arguments share
that job. A duplicate job ID, a missing request, two owners for one request, or
a response that changes a JSON boolean to a number fails qualification. The
private report preserves the job-to-request mapping per observation phase in
`owner_requests`. The installed-release gate performs the same check per
selection. For a separate, narrower observation of the client tools, see
[the scalar evaluation and rollback report](HIA_AGENT_U8_OBSERVATION.md).
The [two-machine development observation](HIA_CROSS_HOST_D458514.md) records
the direct stdio catalog, response checks and failure recoveries for one pair.

## Required inputs

The controller needs the selected Runtime executable, Python 3.10 or newer with
`jsonschema`, and a clean Hepta Git checkout. Supply its full commit ID and the
actual executable SHA-256. The Worker needs its own clean checkout at that same
Hepta commit, its fixed Python installation, and installation pins obtained from
that actual Worker. Controller paths and Worker paths may be different.

Create a private operator runtime JSON configuration with exactly one host and
one `hia_worker`. The namespace relationships are checked, not inferred:

| Configuration field | Required value |
| --- | --- |
| `state_dir` | `<output>.controller-state` |
| `controller_workspace_roots` | `[<output>]` |
| `hosts.<alias>.execution_mode` | `operator` |
| `hosts.<alias>.platform` | `linux` |
| `hosts.<alias>.ssh_target` | Existing authorized SSH alias or target |
| `hosts.<alias>.allow_execute`, `allow_write` | `true` |
| `hosts.<alias>.allow_job_network` | `true`, as required for the operator execution mode |
| `hosts.<alias>.allow_detached_fallback` | `false` |
| `hosts.<alias>.remote_state_dir` | `<remote-root>/owner-state` |
| `hosts.<alias>.allowed_write_path_prefixes` | `[<remote-root>]` |
| `hia_worker.host` | The sole host alias |
| `hia_worker.working_directory` | Clean installed Worker source, outside `remote-root` |
| `hia_worker.state_root` | `<remote-root>/worker-state` |
| `hia_worker.artifact_roots` | `[<remote-root>/inputs]` |

The ordinary Runtime policy checks also apply. Read roots must admit the source,
interpreter and selected private inputs. All three installation digests are
required. The gate creates `remote-root` and its input directory with mode 0700;
its parent must already exist. The output, remote root and controller state must
be unused. Write evidence outside both source checkouts.

```sh
python3 -I -B tests/hia_cross_host_lifecycle.py \
  --runtime /private/runtime/hepta-runtime \
  --runtime-sha256 ACTUAL_EXECUTABLE_SHA256 \
  --hepta /private/controller/Hepta \
  --hepta-revision FULL_HEPTA_COMMIT \
  --config /private/campaign/runtime-config.json \
  --output /private/campaign/result \
  --remote-root /private/worker/campaign \
  --campaign cross-host-example \
  --mode default
```

`default` uses all twelve dedicated HIA tools: discovery, immutable artifact
reads, context and candidate construction, Core/behavior verification, native
emission, encoding verification, actual evaluation, adoption, stale-generation
refusal, rollback, and the keyed final slot snapshot.

`m3-json-core` requires the explicit
`module-built-classic-v9-generational-native-json-core-object-development-v1`
profile and its actual outer installation pin. It verifies the issued M3,
native Core and private JSON composition identities, emits a v9 word-memory ELF
object, and consumes the original and fresh rederivation compiler receipts. Its
reported scope remains object-only: it does not execute or adopt that object.

## Explicit scalar leaf delivery and execution

Use `--mode scalar-leaf` with the same controller arguments and a separate
private configuration. The scene in `tests/leaf_session.py` selects the
Linux x86-64 pure u8 SysV profile. It exercises all twelve HIA tools,
including native execution, adoption in a private slot, stale generation
refusal and rollback. It uses two fixed register assignments and compares
the artifact size. The objective permits equality. An unchanged size
does not establish a speedup or a net optimization benefit.

Use a clean Worker checkout of the paired Hepta revision. It needs a
matching cold report, its actual final B3 compiler, GNU ld, jsonschema
and the Hepta verification dependency `z3-solver==4.15.4.0`. In the
following commands, set `PYTHON` to the absolute Worker Python executable,
`COLD` to that checkout's cold report and `PRODUCER` to a new absolute
directory outside both the checkout and the fresh Worker state.

```sh
set -eu
B3=$("$PYTHON" -IB - "$COLD" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import sys
outer = json.loads(Path(sys.argv[1]).read_bytes())
assert outer["status"] == "COLD_SELFHOST_REPLAY_PASS"
nested = Path(outer["nested_report"]).read_bytes()
assert sha256(nested).hexdigest() == outer["nested_report_sha256"]
print(json.loads(nested)["generations"][-1]["produced_image"])
PY
)
"$PYTHON" -IB tools/build_hia_scalar_leaf_native.py \
  --compiler "$B3" --cold-report "$COLD" --output "$PRODUCER"
MANIFEST="$PRODUCER/producer-manifest.json"
PIN=$(sha256sum "$MANIFEST" | cut -d ' ' -f 1)
"$PYTHON" -B -E -s -m hepta.hia_agent_worker --installation-manifest \
  --selfhost-compiler-manifest "$MANIFEST" --selfhost-compiler-sha256 "$PIN" \
  --selfhost-delivery-profile selfhost-scalar-leaf-v1 \
  --selfhost-execution-profile selfhost-scalar-leaf-execution-v1
```

Use all three output digests from the final command as the Worker
installation pins. Omitting the execution profile yields a different
backend identity. Keep the following fields under `hia_worker`.

| Field | Value |
| --- | --- |
| `python_executable` | The same absolute `PYTHON` |
| `selfhost_compiler_manifest` | The same absolute `MANIFEST` |
| `selfhost_compiler_sha256` | The complete `PIN` |
| `selfhost_delivery_profile` | `selfhost-scalar-leaf-v1` |
| `selfhost_execution_profile` | `selfhost-scalar-leaf-execution-v1` |
| `timeout_seconds` | 120 for the paired observation |
| `memory_max_bytes` | 1073741824 for the paired observation |

Admit the producer directory in the host read roots. Omit M3, hosted,
scalar-call and installed-release selections. Each original owner must
bind both profile arguments and the operator-supplied compiler manifest
digest. Both build receipts must bind the same discovered backend and
producer. The report pins the scene script separately from the gate and
the executable. Keep those bytes fixed during recovery.

The 120,000 ms context budget includes actual comparison and slot changes.
Inspection reads after rollback retain the machine plans, producer
receipts, full-register observations, ABI probes, solver status and
incomplete external cost ledger. The gate does not qualify an installed
Worker release, an arbitrary input program or another target architecture.

### Paired measurement

The observed macOS arm64 controller used the Rust release built from
`48532f57f92e9ea1b30174df2f2efdd168a1ee92` with Rust 1.95.0, the frozen
lockfile and all features. The Linux x86-64 Worker and controller-side
Hepta source were both at `d458514b6da89bdd1bdbee4576d32af46f5fbaae`.
The test driver and scene were supplied separately from the Runtime binary.

| Captured subject | SHA-256 |
| --- | --- |
| Runtime image | `d0560df60e4a7e96305173de128b65dbf8a5ac6b8eb71209c2ef21011c0b7491` |
| Gate | `847c0c75a22ba77a145201aa410cce37a023b22e29379aef271558f1fc3960a4` |
| Leaf session | `02ab723864ea87f386c43661011a7c5a0f21aabffc4a62a174fc77570a72fba6` |
| Cold B3 | `b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96` |
| Producer manifest | `41daba33bcfc5bf6ad076b8038e28f833a693c04229f64936ead28a48e84d7be` |
| Execution backend | `881c3ba2754046daeede70e3a7f8b6ad7d0cb9007cff240e08da5b787374e6ec` |
| Private report | `ff6976701b198b5ccb0bc90c52b817baaafff9947508687c6ab339c225fde0ee` |
| Private journal | `0cebf3a00f71e12af58439c1271fe2a4d51a249b969efe57ae685a485a009dd1` |

The first SSH prerequisite closed with status 255 before any controller
session or Worker existed. The original report was retained and the remote
directory was confirmed absent. A fresh controller evidence directory then
recorded 49 distinct requests, 49 Workers and 49 exact restart replays.
All twelve tools ran. There were 48 completed responses and one expected
`E_HIA_GENERATION_STALE` rejection. Both controllers exited normally.
Worker logs contained 1,287,012 bytes on stdout and zero bytes on stderr.
Each program completed 256 cases and 1,024 ABI probes, with full RAX
observations, matching loaded bytes and five recorded execution queries.
Both shared images measured 13,168 bytes. The outcome was `unchanged`.
The private slot returned to generation 0, epoch 2.

## Evidence and failure handling

`report.json` reports `PASSED` only after both controller sessions exit normally
and the original source and machine identities are rechecked. `journal.jsonl`
is flushed and synced before each dispatch. The retained runtime configuration,
original request keys, job owners, terminal records, complete Worker reports and
stream digests allow inspection of the same original operations.

`INCOMPLETE` preserves the original evidence. Inspect the retained configuration
and original jobs; do not change a request key to retry an uncertain operation.
The gate refuses an existing output namespace. Its report binds the executable
bytes but does not itself attest the binary's build provenance: retain the
separate exact-source build record with the campaign evidence. A passing
development run neither activates a production deployment nor qualifies a
wholly native Worker or an untested profile, architecture or source revision.

If the scene completed and the controller exited normally but owner observation
failed, `--resume-after-scene` consumes the complete original intent/response
journal and inventory. It writes separate `resume-after-scene` evidence, verifies
the original full durable owner records, and continues the restart checks. It
never executes the scene again. An unfinished or unknown original HIA call is
ineligible for this bounded recovery path.

For an interrupted default scene, repeat the original gate command with
`--resume-publication` only when the retained controller exited normally and
the last typed `HIA_OBSERVATION_UNAVAILABLE` names an original job with
`observe_original`. The gate handles the documented publication-change and
page-transport cases. It checks prior report and journal hashes, configuration,
source, machine identities, request sequence and complete owner inventory.
It reconstructs the process digest from the original arguments, executable,
stdin, environment, limits and selected profile. Completed calls come from
the retained journal. The gate observes the last request under the same key
only after confirming the successful terminal and unchanged durable owner.
Only the unissued suffix can create new Workers.

Each continuation writes separate `resume-publication` evidence under the
last retained report. A missing typed response is admissible only for the
earlier gate's recorded page-observation rejection with a matching complete
JSON-RPC request and response. A dropped original status read before dispatch
requires a protocol containing only discovery and owner reads. Other uncertain
outcomes remain incomplete. A matching SSH connection-close response permits
up to five total identical `process_list`, `process_status` or `process_read`
attempts. This rule never retries cancellation, launch or a HIA mutation.

## In-flight controller interruption

`tests/hia_cross_host_inflight.py` accepts the same path, revision, digest and
campaign arguments, without `--mode`. Use another fresh default-profile
configuration and namespace. It reuses the actual SQLite writer-contention
control from Hepta's `test_hia_agent_store_wal_startup.py` in the new private
Worker database. The hold is at most eight seconds; the existing ten-second
journal wait and configured Worker timeout are unchanged.

The test requires an accepted dedicated `hia_artifact` request, its persisted
original Worker identity and a live `running` observation before sending
SIGKILL to the controller process it spawned. It releases its own writer hold,
starts the same controller/configuration again, and observes the exact request
key within the remaining original budget. Passing requires one original Worker,
the completed artifact response, byte-identical replay, the same durable owner,
and complete unchanged terminal logs. The Worker receives no signal. This
qualifies interruption while waiting for the private journal; it does not claim
arbitrary computation checkpoints or recovery from every failure class.

The focused controls run with
`python3 -I -B tests/test_hia_cross_host_lifecycle.py`.
The real private writer control runs with
`python3 -I -B tests/test_hia_cross_host_inflight.py`.

## Failed, timed-out and cancelled original Workers

`tests/hia_cross_host_failure.py` uses the same path, revision, digest and
campaign arguments. Select `--mode failed`, `--mode timed_out`, or
`--mode cancelled`, with a different unused namespace for each invocation.
The supplied configuration must select the ordinary default Worker with its
actual three installation digests and the normal 120-second limit.

| Mode | Private controlled input | Required native result |
| --- | --- | --- |
| `failed` | One deliberately incorrect Worker source pin in the retained campaign configuration | `failed`, exit 2, the actual pin-admission diagnostic |
| `timed_out` | A four-second limit in this campaign configuration and a private journal writer hold of at most eight seconds | `timed_out`, with the timeout flag and confirmed complete terminal |
| `cancelled` | Cancellation through `process_cancel` of this campaign's accepted Worker, after it is observed running during the private writer hold | `cancelled`, with the cancellation flag and confirmed complete terminal |

The latter two fixtures initialize only their new private journal before the
first dedicated discovery request. They do not change the journal's existing
ten-second busy timeout. The ordinary lifecycle and in-flight gates retain
their original Worker budgets and requests.

Each case independently reads the actual installed Worker identity. Its
retained native owner must bind the exact executable, arguments, stdin,
installation profile, environment, request key, memory limit and timeout.
Passing requires `HIA_WORKER_TERMINATED` with `status: unknown` and
`retry_action: observe_original`. An exact repeat and a normally restarted
controller must retain that same response and original Worker, with no new
owner. Both observations retain every stdout/stderr byte, the full original
owner and the same confirmed native terminal.

The first development timeout attempt reached its deadline during the
initial `hia_describe`, before its writer fixture began. That original
`INCOMPLETE` report remains intact. The narrowly scoped
`tests/hia_cross_host_failure_recovery.py` accepts that complete initial
discovery intent/response and normal original controller exit. It verifies a
confirmed timeout before observing the original request, writes separate
`recovery-initial-timeout` evidence, and starts no Worker. Two fresh controller
sessions must preserve the original four-second limit, UNKNOWN response,
owner, terminal and complete logs. This is an initialization-timeout recovery
result; it is not relabelled as a writer-contention result.

The same recovery command also handles a final status disconnect after a
confirmed timeout or cancellation during the private writer hold. Pass
`--original` with the original failure directory, along with the same
`--runtime`, `--runtime-sha256`, `--hepta` and `--hepta-revision`. This path
requires the recorded running job, one matching cancellation if applicable,
the complete original terminal and streams, two normal controller exits,
the same UNKNOWN after restart and the interrupted final status RPC.
Two additional controller sessions compare the same job and every byte
against the pre-restart capture. The gate writes `recovery-terminal-read`
separately. It issues no new cancellation or writer hold.

Run the failure evidence boundary controls with
`python3 -I -B tests/test_hia_cross_host_failure.py`.

## Separate installed-release path

These default and M3 gates exercise the fixed Worker installation path in
`hia_provider::execute_legacy`. Selecting `worker_release_manifest` enters
`execute_selected` and retains a `FrozenOwner`; its installed-release journal,
terminal lease consumer and observation after a new release selection need
separate actual qualification. A machine-encoding image release or a Python
Worker installation does not supply that native Worker subject.

The selected subject requires the actual native Worker entry, capsule,
descriptor, launcher, collection verifier, complete immutable inventory and
installation receipt. It must match the Runtime's current compiled catalog.
Historical retained catalogs permit observation of an existing frozen owner;
they do not authorize a new selected release. Missing historical installation
members, a fixture business program, or component-only lease evidence cannot
replace a complete current installation.

`tests/hia_selected_release_prepare.py` prepares the operator side on the Linux
Worker host. Supply an existing real subject and its SHA256, the exact clean
helper-source commit, a native ledger policy image with its SHA256, and the
private base runtime configuration. It pins all seven helper modules, derives
authority from the actual host and controller/Worker state paths, and initializes
one new empty HIA ledger. It never generates a subject or dispatches a Worker.
Its successful status is `INITIALIZED_NOT_WORKER_QUALIFIED`. Installation,
Worker state and ledger remain disjoint. Both output and journal must be new;
an interrupted preparation is retained rather than silently reinitialized.

```sh
python3 -I -S -B tests/hia_selected_release_prepare.py \
  --base-config /private/base-config.json \
  --subject /immutable/release-a-subject.json --subject-sha256 ACTUAL_SUBJECT_SHA256 \
  --helper-source /exact/Hepta --helper-revision FULL_COMMIT \
  --policy-image /qualified/installed-release-ledger.image.bin \
  --policy-image-sha256 ACTUAL_IMAGE_SHA256 \
  --output /private/selection-a --journal-root /private/ledger-a
```

Prepare a second real installation with the same artifact roots and authority,
a different subject, and its own ledger. Transfer both generated runtime
configurations to the controller unchanged. The base configuration must already
use the eventual gate output as its sole controller workspace and
`<output>.controller-state` as its state directory. Remote state paths are
`<remote-root>/owner-state` and `<remote-root>/worker-state`; only that remote
root is admitted for writes. The gate observes the prepared private root and
requires both business-state directories to be absent. Artifact roots may be
empty: this gate uploads UTF-8 and does not broaden the installed capsule scope.

`tests/hia_cross_host_selected.py` records client source, working-directory Git
source, Runtime binary, installed catalog, supplied subjects and original
installation receipts separately. Construction/cold qualification is not
inferred from a working-directory revision or inherited from an earlier report.

```sh
python3 -I -B tests/hia_cross_host_selected.py \
  --runtime /private/hepta-runtime --runtime-sha256 ACTUAL_RUNTIME_SHA256 \
  --hepta /exact/client-source --hepta-revision FULL_CLIENT_COMMIT \
  --catalog /exact/selected-catalog.json --catalog-sha256 ACTUAL_COMPILED_CATALOG_SHA256 \
  --worker-source /remote/exact/worker-source --worker-revision FULL_WORKING_DIRECTORY_COMMIT \
  --observation-python /usr/bin/python3 \
  --config-a /controller/config-a.json --config-b /controller/config-b.json \
  --receipt-a /remote/original-install-a.stdout --receipt-b /remote/original-install-b.stdout \
  --output /controller/new-scene --remote-root /remote/private-scene --campaign unique-campaign
```

The gate executes discovery, manifest reads and an artifact upload under A,
then replays the exact requests after a controller restart. After selecting B,
it observes A's original keyed mutation before issuing any new B requests.
B performs its own discovery and upload; a final restart reobserves both
original mutations. Each original job must retain its complete native request,
selected profile, frozen owner, successful terminal and stdout/stderr. Complete
job inventories rule out replacement Workers. Implicit read-only discovery IDs
are profile-bound; only explicit keyed mutations are claimed to survive a
different release selection. The report distinguishes a changed collection,
changed Worker identity and changed installation locator.

MCP `completed` does not prove lease consumption. For every original job the
gate independently reads the actual request, supervisor start, cgroup origin,
durable exit/witness and `worker-release-terminal.json`. It calls only the
pinned helper's read-only `observe` operation. Passing requires native ledger
state `RELEASED` (3), the exact original lease/body/job, the complete proof SHA256,
and raw ledger bytes matching that observation. No gate code invokes a release
transition. Missing proofs and retained `BOUND`/`FENCED` leases are recorded even
when the business response completed. Already consumed proofs cannot change.
This covers successful original native-owner consumption; installed failure
custody, reclamation, source-version upgrade semantics and production activation
need their own actual evidence.

Run the negative boundary controls with
`python3 -I -B tests/test_hia_cross_host_selected.py`. Their labelled synthetic
records reject altered authority, expanded installation limits and purported
release without its actual proof. Their success is not an installed-Worker
qualification result.
