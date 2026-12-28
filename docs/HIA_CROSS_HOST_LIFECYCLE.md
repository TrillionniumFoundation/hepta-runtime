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
