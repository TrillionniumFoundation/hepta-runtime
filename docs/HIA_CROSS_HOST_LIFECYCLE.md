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
`tests/hia_cross_host_failure_recovery.py` accepts only that complete initial
discovery intent/response and normal original controller exit. It verifies a
confirmed timeout before observing the original request, writes separate
`recovery-initial-timeout` evidence, and starts no Worker. Two fresh controller
sessions must preserve the original four-second limit, UNKNOWN response,
owner, terminal and complete logs. This is an initialization-timeout recovery
result; it is not relabelled as a writer-contention result.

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

### Read-only snapshot of an actual native installation

`tests/hia_worker_release_snapshot.py` runs on the Linux x86_64 Worker host.
It consumes the unchanged output of the original native protocol-03 installer:
`<installation>.native-install-evidence/{stdout.bin,stderr.bin,process.json}`.
The operator supplies the full stdout and process digests, the collection and
catalog digests, and the actual compiler and cold-report digests. Compiler,
cold-report and installer paths are read from the original process arguments;
the snapshot command does not choose replacements or rerun installation.

The tool pins exact clean Runtime and Hepta Git commits and trees. It reads
the original Runtime capture implementation and extracts only the existing
collection reader and process-group lifetime functions from the pinned Hepta
source. No native builder module is imported or executed. The original success
envelope must contain all 23 unconfigured installation fields, every named
profile and controller member must exist in the complete inventory, and the
original process must retain its 3600-second work / 3603-second observer budget,
successful terminal, full stdout digest and empty stderr digest. The original
installer bytes must equal the actual `hia-worker-install` collection member.

The HIASET01 protocol permits at most 400 members across at most four volumes;
each legacy volume separately contains 1–384 members. Subject metadata must
describe a feasible aggregate, and the snapshot checks every volume's actual
partition before the source-pinned original reader verifies all members and
payloads. The earlier total-member cap of 384 incorrectly reused the per-volume
limit. The Runtime retains its narrower 512 MiB complete-collection limit,
the 256 MiB per-volume and 128 KiB manifest limits, at most 768 files and 768
directories in the complete installation, and at most 1 MiB for the canonical
subject. The closed subject schema does not gain synthetic per-volume evidence.
Symlinks, special files, omitted or extra Store members, changed file modes,
and replaced physical inputs fail admission. The tool never trims a collection
or an installation to fit these limits. It verifies the complete HIASET01 bytes
with the original reader, checks every installed collection member, and binds
the entry's actual ELF configuration, profile, descriptor, capsule and launcher.

Two held native images perform read-only observations: the installed entry's
`--installation-manifest` command and the installed `hia-release-set verify`
command on the complete collection. Each has a 120-second observation deadline
and the unchanged three-second process-group cleanup function. Full raw streams
and process records remain in the new private output directory. Unknown cleanup
cannot become terminal stream evidence, and failed probes produce no subject.
The tool rechecks complete bytes, physical metadata, installation inventory and
source identity after these observations.

```sh
/usr/bin/python3 -I -S -B tests/hia_worker_release_snapshot.py \
  --runtime-source /exact/runtime --runtime-revision FULL_RUNTIME_COMMIT \
  --runtime-tree FULL_RUNTIME_TREE --observer-sha256 ACTUAL_OBSERVER_SHA256 \
  --hepta-source /exact/native-source --hepta-revision FULL_WORKER_SOURCE_COMMIT \
  --hepta-tree FULL_WORKER_SOURCE_TREE \
  --installation /actual/installation-a \
  --collection /actual/release.hiapack --collection-sha256 ACTUAL_COLLECTION_SHA256 \
  --catalog-sha256 ACTUAL_SOURCE_CATALOG_SHA256 \
  --installation-result /actual/installation-a.native-install-evidence/stdout.bin \
  --installation-result-sha256 ACTUAL_INSTALL_STDOUT_SHA256 \
  --installation-process /actual/installation-a.native-install-evidence/process.json \
  --installation-process-sha256 ACTUAL_INSTALL_PROCESS_SHA256 \
  --compiler-sha256 ACTUAL_ORIGINAL_COMPILER_SHA256 \
  --cold-report-sha256 ACTUAL_ORIGINAL_COLD_REPORT_SHA256 \
  --output /private/new-snapshot-a
```

Artifact roots default to the original empty list. If the actual installation
used roots, repeat `--artifact-root` in precisely that original order. The
capsule, original installation arguments and later selected configuration must
all preserve the same roots. Output must be new and disjoint from the installed
files, original evidence, source checkouts and artifact roots.

Success writes `worker-release-subject.json` and an independent
`snapshot-observation.json` with status
`SNAPSHOT_COMPLETE_NOT_MCP_QUALIFICATION`. This is an operator-pinned observation
of an actual installation; it is not a subject claimed to have been emitted by
the native installer, a repeat of the original installation execution, a new
cold-build qualification, or an installed MCP lifecycle qualification. Keep the
original durable installation job and its full evidence separately. Real MCP
execution, restart, terminal lease consumption and selection change remain the
subsequent gate's responsibility. If two original installations use one source
and one collection, report their difference as installation identity; do not
claim a Worker source upgrade.

The snapshot's source controls run with
`/usr/bin/python3 -I -B tests/test_hia_worker_release_snapshot.py` and are wired
into the six-mode HIA contract workflow. Synthetic parser and failure controls
in that suite never create an installed qualification receipt.

### Prepare the selected ledger and exercise the real Worker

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
