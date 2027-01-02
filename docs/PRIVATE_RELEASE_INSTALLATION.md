# Private Core and Runtime package installation

The v3 private release contains the exact selected Runtime binaries, all tracked
Core source, the original cold/compiler, language, MCP and six formal reports,
and the operator install/upgrade client with its complete Python import and
configuration inputs. The package has no Git checkout.

## Select and inspect an extracted package

Select the manifest SHA-256 from the release channel you have chosen, and extract
the archive into a new private directory while preserving its file modes. The
archive root is `hepta-core-runtime/`. Verify the complete archive SHA-256 from
the selected channel before extraction. A generic Python `tarfile` data filter
adds owner-write permission to readonly inputs; that changes the pinned B3 mode
and is correctly refused. Preserve the selected ordinary archive modes (for
example with GNU tar after the complete archive digest check); never repair
permissions on an unverified payload. Run the entry with isolated Python imports:

```sh
python3 -I -B /absolute/hepta-core-runtime/deploy/release_package.py \
  --manifest /absolute/hepta-core-runtime/manifest.json \
  --expected-manifest-sha256 SELECTED_MANIFEST_SHA256 \
  --check-client-import
```

Admission checks every ordinary package file and directory, all byte/mode pins,
both binaries, the exact retained source inventory, all shipped catalogs and deployment
contracts, the fixed Core/Runtime pair, and retained build/proof member bindings.
It loads the Client from captured source bytes without connecting to an endpoint.
It does not execute a Worker, install a service, or authenticate a publisher.
The digest selects bytes; the operator obtains it from their chosen channel.
Original qualification reports retain their original scope.

Original reports remain under `qualification/`, Core source under `core/source/`,
and the admitted cold B3 under `core/cold-B3.bin`. The package's false flags for
service installation, cross-boot recovery, whole native Worker, full-language
formal proof, and Mac/Android release qualification remain unchanged.

## Explicit execution catalogs

The package includes the default and c703 catalogs together with the explicit
Mac ARM64 scalar and Linux owned catalogs and their deployment contracts.
Admission compares each explicit catalog with the same file in the complete
packaged Core source and regenerates its contract from the captured registry
projection. The catalog CLI works directly from the extracted package:

    python3 -B /absolute/hepta-core-runtime/deploy/hia_mcp_catalog.py --execution-mode linux-owned-native-v1 --output /absolute/reports/linux-owned-contract.json

Use macos-arm64-scalar-executable to inspect the Mac scalar selection.
Each execution mode retains its existing configured host, operator, installation
manifest and actual-call requirements. The package's qualification scope remains
the profile recorded in its original release reports.


## Installed reviewed-program source closure

The package carries the explicit reviewed-program CLI, its resource and host
modules, all nine existing Worker/verity/terminal source dependencies, the original
Runtime START/STATUS source in jobs.rs, and the matching acceptance entry.
The fourteen members are individually bound by the selected package manifest.
The v3 operator-client contract lists the same complete set. An archive that
omits or changes one of these members is refused. A newly built standalone-v2
package carries the same group; older v2 packages that contain none of the group
retain their existing contract.

Retain the entire admitted extraction as installation material at a fixed path.
For the separately authorized fs-verity installation, select that extraction as
the operator configuration's runtime_root and derive its thirteen source_pins
from those same manifest-bound bytes. The acceptance entry is shipped alongside
them and runs from that installation root. Do not copy only the CLI or point an
installed operator at a temporary development checkout. The existing controller
installer copies its controller binary; it does not silently install fs-verity
images, create the reviewed-program authority, or activate this explicit mode.

After complete package admission, the installed entry is:

    <pinned-python> -I -B /absolute/hepta-core-runtime/deploy/worker-connected-verity/reviewed_program.py --help

The actual execution/recovery acceptance entry is:

    <pinned-python> -I -B /absolute/hepta-core-runtime/tests/hia_reviewed_program_integration.py --help

These import/help checks require no Git metadata and perform no native execution.
The producer's admit action still requires its original normal Core/Runtime
sources and exact original producer evidence. Installation, start and recovery
retain the root-owned operator selection, fixed keys, source pins, immutable image
manifest, original process owner, deadlines and refusal rules documented in
deploy/worker-connected-verity/REVIEWED_PROGRAM.md. Package compatibility grants
no execution authority and does not qualify the default sealed/memfd mode.

## Explicit operator installation

Use the existing normal Linux login and explicitly selected existing SSH aliases.
Keep the report outside the package. The original installer still checks those
actual hosts, requires its original user-systemd environment, refuses an existing
installation, and preserves the original rollback behavior.

```sh
python3 -I -B /absolute/hepta-core-runtime/deploy/install-operator-user.py \
  --binary /absolute/hepta-core-runtime/bin/hepta-runtime \
  --release-manifest /absolute/hepta-core-runtime/manifest.json \
  --expected-release-manifest-sha256 SELECTED_MANIFEST_SHA256 \
  --host main=EXISTING_SSH_ALIAS --out /absolute/reports/install.json
```

Use the original `--check-only` to inspect declared hosts first. That inspection
performs original SSH probes; standalone package admission performs no host probes.
Supplying only one package-selection argument is an error. A changed package is
refused before service activation. Omit both selection arguments only for the
original clean Git-checkout path; failed package admission never falls back to Git
or an unbound binary.

## Explicit upgrade

The same package-selection arguments are available on
`deploy/upgrade-operator-user.py`. Its original successful real-host matrix,
installed host set, matching source revision and binary, original active process,
selected independent recovery service, once-only job recovery, rollback checks, and unchanged
configuration/token requirements still apply. Source-only or mocked service tests
are not such a matrix. The receipt labels package source identity as the
caller-selected declaration with its exact retained inventory; it manufactures
no Git HEAD.

Each installation or upgrade attempt records its remote operation keys before
starting validation work. UID checks use the mandatory durable-process key;
Unicode PTY checks and restart probes use their own keys for each configured
host. Restart reconciliation repeats the original request and key and requires
the original job identity, complete output and exactly one execution. Probe
directories are newly created with mode 0700 under each target's installed
runtime state directory. Host names and remote homes come from the installation,
so the controller need not have a host named main or share a target's home path.

A package upgrade additionally requires the same original successful real-host
matrix covering the installed host set. Its binary digest and source revision
must match the selected package. The existing activity refusal, recovery
service, immutable binary, original unit/manifest backup, restart, durable
job replay and final executable checks remain required.

The activity gate traverses every PTY inventory page and reads the original
host/session identity again. A discovery summary does not confirm termination.
Running, unknown, unavailable or malformed observations refuse the upgrade;
the gate does not close another task's terminal.

    python3 -I -B /absolute/hepta-core-runtime/deploy/upgrade-operator-user.py \
      --release-manifest /absolute/hepta-core-runtime/manifest.json \
      --expected-release-manifest-sha256 SELECTED_MANIFEST_SHA256 \
      --binary /absolute/hepta-core-runtime/bin/hepta-runtime \
      --matrix /absolute/evidence/actual-host-matrix.json \
      --exercise-rollback \
      --out /absolute/evidence/operator-rollback.json

--exercise-rollback retains its original meaning: after starting the admitted
candidate it injects the existing validation failure, restores the original unit
and manifest, restarts the original binary and records the restoration result.
It is a real service action when used on an installation; package verification
alone does not authorize that action. Normal upgrades use the same existing
command without that drill flag. Package changes detected before final use are
refused, and a change detected after service switching enters the original
rollback branch. A package declaration never substitutes for the real-host
matrix.

### Independent recovery selection

The default recovery profile remains desktop-commander-user-v1. It requires
the existing Desktop Commander user service to have an independent live PID,
then requires the same PID after the upgrade or rollback.

A controller with an existing system OpenSSH recovery route can explicitly
select system-openssh-roundtrip-v1. Supply the actual ssh.service or
sshd.service unit, an existing peer alias reachable from the controller and an
existing return alias on that peer which reaches the controller login:

    --recovery-profile system-openssh-roundtrip-v1 \
    --recovery-system-unit ssh.service \
    --recovery-peer-ssh-alias EXISTING_PEER_ALIAS \
    --recovery-return-ssh-alias EXISTING_CONTROLLER_RETURN_ALIAS

Add these arguments to the upgrade command above, including the rollback drill
when requested. This profile observes the independent system service, root-owned
unit/drop-in/configured executable files, and daemon PID/start time/control group.
It then performs fresh, strict authenticated SSH connections from controller to
peer and back. The returning process must match the controller's UID, home,
hostname and boot, and its observed parent chain must reach that same system
daemon. A different SSH daemon on the same machine cannot satisfy that binding.

The complete route is observed before switching the controller and again after
the upgrade or restoration. Changed or unavailable recovery refuses success,
even if the original binary was restored. No SSH key, trust record, service unit
or configuration is created or relaxed. Configured executable checks do not
attest loaded process memory. Reports record this OpenSSH observation separately
and make no Desktop Commander verification claim for that profile.


A successful admission or `--help` smoke only checks archive/client compatibility.
Actual installation and upgrade remain separate operations with their own
original reports and authority.

## Release workflow client smoke

After the original build, cold, language, MCP and six formal gates, the release
workflow checks the sealed archive receipt against the same source pair, validates
every member, and creates a new private extraction using descriptor-bound writes.
Only newly created files receive the selected ordinary modes. It then actually
runs standalone admission with Client import and both operator entry points with
`--help`, without Git metadata. The retained smoke report and original Python
streams bind the original archive and manifest digests; Runtime execution and
service installation remain false for this check.

The first installer refuses every pre-existing unit/config/token name, including
a dangling symlink. Its initial files are published atomically with create-only
semantics; a name introduced after the initial check also causes refusal.

## Standalone manifest-v2 compatibility

The independent `scripts/build_private_release.py` builder retains its closed Linux manifest-v2 format. The same operator entry points accept this format only by its explicit manifest SHA and exact schema. The standalone manifest declares source/build metadata and verifies complete payload bytes; it does not contain or inherit the v3 formal, cold, language or MCP qualification. A v3 admission failure never selects the standalone consumer as a fallback. Newly built standalone packages include the versioned consumer and the original install/upgrade Python import closure, and can be consumed without a Git checkout.


## Explicit Ubuntu 24.04 Worker installation

The packaged entry `deploy/worker-connected-verity/platform.py` describes and
configures `ubuntu-24.04-connected-fsverity-v1`. Its support matrix and the
generated existing Runtime `hia_worker_connected_verity` field use the same
platform description. Follow the packaged
[connected-fsverity installation guide](../deploy/worker-connected-verity/README.md)
for the administrator manifest, exact kernel and eight-tool pins, create-only
configuration, and original same-key observation rules.

The v2 builder includes every platform member from that declaration; a
platform-capable v2 manifest cannot omit the entry or one of its dependencies.
The v3 required source and operator-client contracts include the same members.
A genuinely older v2 payload may retain its original contract, but it cannot
use the new platform configuration entry without the complete reviewed-program
and platform inputs. Merely admitting either package does not qualify a
kernel, Worker, installed release Runtime consumer, or cross-boot recovery.
The old disconnected-memfd EACCES remains separate, and no execution failure
automatically changes the selected backend.

## Current hosted typed Worker subject

The separate profile `linux-current-hosted-python-worker-v1` installs a
current Python hosted Worker behind the existing ordinary typed MCP route.
It does not use `hepta.hia.worker-release-subject.v1`, a native HIASET01
collection, or a historical native receipt. The connected-fsverity image profile
and its original release/ledger/terminal requirements remain separate.

Use the actual verified standalone v2 Runtime package produced from the selected
release binaries. The adapter is the package member
`deploy/worker-current-hosted.py`. The v3 package also carries its
source for closure, but this explicit execution profile selects the v2 package
domain. Its own verifier still checks the complete original v2 manifest and both
release binaries. The complete Core source is installed separately, without a
Git directory, from the same selected Core commit. The original source-row map
and raw Git commit are explicit administrator inputs. The installer reconstructs
the Git tree from every row, verifies the raw commit object identity, compares
every installed byte and mode, and requires the Core commit to equal the Runtime
package's source pair. A source row is never substituted for an installation
receipt or a published qualification.

Prepare a root-controlled package root, complete Core root, Python interpreter,
and output parent. All path ancestors and imported source files must be owned
by root and not writable by the operator or another user. Normal source modes
remain 0644/0755; no execution permission is added to a directory or AppArmor
rule. The operator remains a non-root configured account with zero effective,
permitted, inheritable and ambient capabilities. Its selected supplementary
groups must be an actual subset of that account's groups. The installer does
not alter accounts, services, namespaces, policy, mounts or tool permissions.

The explicit operator JSON contains only host, uid, gid, groups, state_root,
artifact_roots, timeout_seconds and memory_max_bytes. This profile keeps the
ordinary 120-second / 1-GiB Worker defaults. The base Runtime configuration must
contain the actual Linux operator host and three new distinct controller,
transport and Worker state paths. It must not already select another HIA or
Android execution route. Host authority and all unrelated configuration fields
remain unchanged; the installer cannot expand read or write path prefixes.

Run the package's adapter with an isolated, pinned interpreter:

```sh
/installed/python -I -B /installed/runtime/deploy/worker-current-hosted.py install \
  --profile linux-current-hosted-python-worker-v1 \
  --package-root /installed/runtime \
  --package-manifest-sha256 ACTUAL_RUNTIME_MANIFEST_SHA256 \
  --core-root /installed/core \
  --core-rows /administrator/Core-SOURCE_ROWS.json \
  --core-rows-sha256 ACTUAL_CORE_ROWS_SHA256 \
  --core-commit-raw /administrator/Core-COMMIT.raw \
  --core-commit-raw-sha256 ACTUAL_CORE_RAW_SHA256 \
  --operator-file /administrator/hosted-operator.json \
  --operator-sha256 ACTUAL_OPERATOR_SHA256 \
  --base-config /administrator/runtime-base.json \
  --base-config-sha256 ACTUAL_BASE_CONFIG_SHA256 \
  --output /installed/current-hosted/new-selection
```

This is an administrator installation action. It uses create-only publication;
existing output or state cannot be converted. The complete successful command
result, not the retained INPUTS_VERIFIED file alone, admits the installation.
It creates a root-owned mode-0444 subject, a root-owned mode-0555 launcher whose
filename and literal input bind the subject digest, an operator-owned private
runtime.json, and an installation record. The package and complete Core source
are checked before any namespace or Worker request is admitted. Partial output
is retained on failure and cannot be adopted as a completed installation.

The generated configuration selects only the existing hia_worker object.
Its python_executable is explicitly a Worker-protocol launcher, not an arbitrary
Python command interface. It admits the exact original -B/-E/-s/-m Worker
arguments and the fixed state, artifact roots and three source identities.
Extra interpreter flags, native helper selectors and implicit HEPTA_HIA_
environment selections are refused. On a new ordinary request it rechecks the
package, complete installed Core, current worker/backend/catalog identities,
boot, user namespace, interpreter and credentials. It then calls the unchanged
hepta.hia_agent_worker reference-service entry. The original wire request and
correlation report remain intact. The bounded report is published only after
source custody has been checked again.

Use the package's release hepta-runtime binary with runtime.json for actual
typed MCP calls. The existing durable process owner observes a matching key
before launching. A same-key changed request must collide, and a new controller
must retain the original namespace and exact configuration. An unconfirmed
first response is not permission to send a replacement START. When no original
job identity is available, retain UNKNOWN and use existing status/read evidence;
do not submit an unknown key as a new typed request and label it observation.
No current subject read or Worker invocation is needed when Rust successfully
observes the original admitted job.

Qualification is reported in separate domains: package/source controls, actual
installed hosted typed MCP, the three reviewed HIA fs-verity programs and their
recovery, and the original native Worker. A hosted response proves only the
actual declared Python service route. It does not turn the old default memfd
EACCES into success, create full native Worker qualification, or establish
cross-boot recovery.

## Original operator acceptance observations and upgrade matrices

The standalone `tests/operator_acceptance.py` remains the original single-host
SSH/MCP canary. Its JSON is an output of that test, with ten checks or thirteen
when its existing sudo option is explicitly selected. It is not an upgrade
matrix. The historical six-host harnesses remain unchanged: their summaries,
paths, and old source/binary fields cannot be relabelled as the new format.

Both current package layouts include `deploy/capture-operator-acceptance.py`,
the unchanged canary and HTTP client, and the exact three original lifecycle
sources `hia_release_formal_owner.py`, `hia_release_formal.py`, and
`hia_release_bundle.py`. A package that declares matrix-capable upgrade code
without this complete capture source set is refused. Legacy v2 packages without
that capability keep their original package domain.

The capture entry is an explicit Linux caller. It does not run during packaging,
package admission, help, matrix assembly, or an inactive request. A separately
reviewed request must contain exactly these fields:

```json
{
  "schema": "hepta.runtime.operator-acceptance-capture.v1",
  "ready": false,
  "intent_id": null,
  "release_manifest": null,
  "expected_release_manifest_sha256": null,
  "binary": null,
  "hosts": [],
  "host": null,
  "sudo_smoke": false,
  "evidence_directory": null
}
```

This is an inactive template, not an execution request. Fill it from the actual
selected package, installed host selection, and a new private evidence path.
Each host row must have exactly `host`, `ssh_target`, integer `uid`, and
`platform` (`linux` or `macos`). Every call selects the same complete host set
and one member of that set. Existing aliases and authorization are used as
selected; the entry does not install keys, change SSH configuration, or change
sudo policy. The sudo option is explicit and preserves the original test body.

After separate authorization of that concrete request, the entry accepts the
literal invocation `/absolute/python -I -B /absolute/package/deploy/capture-operator-acceptance.py --request /absolute/request.json --request-sha256 <full-sha256>`.
The Python path must be canonical. The request digest, package admission,
source/binary/pair identity, complete original program bytes, and selected
interpreter/shell file identities are checked before the original call.
The create-only intent and original request are written before dispatch.
A repeated evidence path is refused; there is no retry loop.

The entry passes the original canary argv to the unchanged lifecycle owner.
It shares the original 360-second deadline and the owner's original three-second
cleanup bound. Owner use here establishes child lifecycle custody only; it does
not turn this canary into a formal proof. Complete owner requests, returns,
script, both output streams and the canary's complete JSON are retained.
Each admitted input and retained result is read again, including after final
owner validation, before a usable `OBSERVATION.json` is published. Failure
records remain failures; an old summary is never filled in with new identities.

Assembly is read-only. Its plan has schema
`hepta.runtime.operator-matrix-assembly.v1`, the same explicit `hosts` list,
and one `observations` item per host containing an absolute `path` and its
independently selected full `sha256`. Run the package verifier's existing
manifest/binary selection with `--assemble-operator-matrix /absolute/plan.json`.
Only a fully admitted matrix is written to stdout. Source files, host services,
and the observations are not changed. Select original successful observations
through the operator's trusted custody channel; SHA-256 checks content and does
not authenticate the producer.

The assembler and upgrade entry use one validator. It requires exact booleans
and integer exit statuses, one ordered row per selected host, complete original
call/return identities and output bytes, unchanged input identities, matching
Runtime source tree, binary and complete Core pair, and successful original
owner cleanup. Missing, duplicate, extra, contradictory, changed or mismatched
records are refused. Upgrade performs this validation before reading its token,
taking its installation lock, or contacting services.

A valid matrix records the original canary observations. It does not authenticate
a publisher, authorize installation, prove cross-boot recovery, or establish
that a service has been installed. The existing explicit upgrade/recovery path
still owns its actual installation, restart, rollback and recovery checks.
No package smoke/help result or metadata-control result substitutes for them.
